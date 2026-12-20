package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pglogrepl"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/spf13/viper"
	"github.com/wal-g/wal-g/internal"
	"github.com/wal-g/wal-g/internal/compression"
	conf "github.com/wal-g/wal-g/internal/config"
	"github.com/wal-g/wal-g/internal/ioextensions"
	"github.com/wal-g/wal-g/pkg/storages/storage"
	"github.com/wal-g/wal-g/utility"
)

const anchorKey = "wal-verify/anchor.json"

// Bu belgeyi kurtarma alanı dışındaki yetkili hazırlar. Alıcı, slot veya
// sunucu konumundan yeni bir başlangıç yetkisi türetemez.
type receiveAnchor struct {
	SystemID    string `json:"system_id"`
	Timeline    uint32 `json:"timeline"`
	Epoch       uint64 `json:"epoch"`
	Slot        string `json:"slot"`
	SegmentSize uint64 `json:"segment_size"`
	Start       string `json:"start_lsn"`
	BaseKey     string `json:"base_key"`
	BaseSHA     string `json:"base_sha256"`
}

type verifiedArchive struct {
	root        storage.Folder
	compressor  compression.Compressor
	anchor      receiveAnchor
	file        string
	raw         []byte
	previous    string
	next, flush pglogrepl.LSN
	magic       uint16
}

// PostgreSQL tırnaksız slot adını küçük harfe dönüştürür.
func (x receiveAnchor) matchesSlot(configured string) bool {
	return x.Slot != "" && x.Slot == configured && strings.ToLower(x.Slot) == x.Slot && ValidateSlotName(x.Slot) == nil
}

// ParseLSN iki sayıyı okuduktan sonra kalan metni denetlemez.
func verifiedLSN(text string) (pglogrepl.LSN, error) {
	n, err := pglogrepl.ParseLSN(text)
	if err != nil || n == 0 || n.String() != text {
		return 0, errors.New("invalid or noncanonical WAL position")
	}
	return n, nil
}

// ReceiveVerified yalnız önceden ayrılmış bir fiziksel slotla ve tek
// zaman çizgisinde çalışır. Eski alıcı ve arşiv biçimi değişmez.
func ReceiveVerified(ctx context.Context, u *internal.RegularUploader, file string) error {
	if viper.GetString(conf.UploadWalMetadata) != WalNoMetadataLevel || !storage.SupportsCreateObject(u.Folder()) {
		return errors.New("verified receive requires conditional create and NOMETADATA")
	}
	a := &verifiedArchive{root: u.Folder(), compressor: u.Compression(), file: file}
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	a.raw = raw
	if err = json.Unmarshal(raw, &a.anchor, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	if !a.anchor.matchesSlot(internal.GetPgSlotName()) {
		return errors.New("invalid verified slot")
	}
	conn, err := pgconn.Connect(ctx, "replication=yes")
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	ident, err := pglogrepl.IdentifySystem(ctx, conn)
	if err != nil {
		return err
	}
	// Kaynak ve slot aynı bağlantıda okunur. Eksik slot oluşturulmaz.
	slot, err := conn.Exec(ctx, "READ_REPLICATION_SLOT "+a.anchor.Slot).ReadAll()
	if err != nil {
		return err
	}
	if len(slot) != 1 || len(slot[0].Rows) != 1 {
		return errors.New("expected a physical replication slot")
	}
	row := slot[0].Rows[0]
	if len(row) != 3 || string(row[0]) != "physical" || string(row[2]) != strconv.Itoa(int(ident.Timeline)) {
		return errors.New("missing slot or incompatible restart timeline")
	}
	restart, err := verifiedLSN(string(row[1]))
	if err != nil {
		return err
	}
	major, _, _ := strings.Cut(conn.ParameterStatus("server_version"), ".")
	switch major {
	case "17":
		a.magic = 0xD116
	case "18":
		a.magic = 0xD118
	default:
		return errors.New("verified receive requires PostgreSQL 17 or 18")
	}
	for _, setting := range []struct{ query, want string }{
		{"SHOW wal_segment_size", fmt.Sprintf("%dMB", WalSegmentSize>>20)},
		{"SHOW wal_block_size", "8192"},
	} {
		values, err := conn.Exec(ctx, setting.query).ReadAll()
		if err != nil {
			return err
		}
		if len(values) != 1 || len(values[0].Rows) != 1 || len(values[0].Rows[0]) != 1 || string(values[0].Rows[0][0]) != setting.want {
			return fmt.Errorf("unsupported source setting for %s", setting.query)
		}
	}
	if err = a.resume(ctx, ident, restart); err != nil {
		return err
	}
	err = pglogrepl.StartReplication(ctx, conn, a.anchor.Slot, a.next, pglogrepl.StartReplicationOptions{Timeline: ident.Timeline, Mode: pglogrepl.PhysicalReplication})
	if err != nil {
		return err
	}
	seg := NewWalSegment(a.anchor.Timeline, a.next, WalSegmentSize)
	for {
		if _, err = seg.stream(ctx, conn, StandbyMessageTimeout, a); err != nil {
			return err
		}
		if err = a.publish(ctx, seg); err != nil {
			return err
		}
		seg, err = seg.NextWalSegment()
		if err != nil {
			return err
		}
	}
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func (a *verifiedArchive) checkAnchor(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	local, err := os.ReadFile(a.file)
	if err != nil {
		return err
	}
	remote, err := a.read(ctx, anchorKey, int64(len(a.raw)))
	if err != nil {
		return err
	}
	if !bytes.Equal(local, a.raw) || !bytes.Equal(remote, a.raw) {
		return errors.New("verified receive anchor changed")
	}
	return ctx.Err()
}

// Koşullu yerel oluşturma, dosyayı Sync tamamlanmadan görünür kılar.
// Önceki yazıcı bu aralıkta durmuşsa tam bir GET tek başına yetmez.
func syncLocalRead(r io.ReadCloser) error {
	var closer io.Closer = r
	if wrapped, ok := r.(ioextensions.ReadCascadeCloser); ok {
		closer = wrapped.Closer
	}
	file, ok := closer.(*os.File)
	if !ok {
		return nil
	}
	// Windows salt okunur dosyayı ve üst dizini bu yolla eşitleyemez.
	if runtime.GOOS == "windows" {
		return errors.New("verified receive requires local file and directory sync, unsupported on Windows")
	}
	if err := file.Sync(); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(file.Name()))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (a *verifiedArchive) read(ctx context.Context, key string, limit int64) ([]byte, error) {
	r, err := a.root.ReadObject(ctx, key)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil {
		err = syncLocalRead(r)
	}
	err = errors.Join(err, r.Close())
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("oversized verified archive object")
	}
	return data, nil
}

func (a *verifiedArchive) resume(ctx context.Context, id pglogrepl.IdentifySystemResult, restart pglogrepl.LSN) error {
	x := a.anchor
	start, err := verifiedLSN(x.Start)
	if err != nil || x.Epoch == 0 || x.SystemID != id.SystemID || id.Timeline <= 0 || x.Timeline != uint32(id.Timeline) ||
		x.SegmentSize != WalSegmentSize || x.SegmentSize < 1<<20 || x.SegmentSize > 64<<20 || x.SegmentSize&(x.SegmentSize-1) != 0 ||
		uint64(start)%x.SegmentSize != 0 || restart == 0 || restart > id.XLogPos || start > id.XLogPos || !fs.ValidPath(x.BaseKey) {
		return errors.New("inconsistent verified receive anchor")
	}
	if err = a.checkAnchor(ctx); err != nil {
		return err
	}
	base, err := a.read(ctx, x.BaseKey, 64<<20)
	if err != nil {
		return err
	}
	var manifest struct {
		Version  int    `json:"PostgreSQL-Backup-Manifest-Version"`
		System   uint64 `json:"System-Identifier"`
		Checksum string `json:"Manifest-Checksum"`
		Ranges   []struct {
			Timeline uint32
			Start    string `json:"Start-LSN"`
			End      string `json:"End-LSN"`
		} `json:"WAL-Ranges"`
	}
	boundary := bytes.LastIndex(base, []byte("\n\"Manifest-Checksum\":"))
	if boundary < 0 || digest(base) != x.BaseSHA || json.Unmarshal(base, &manifest) != nil || manifest.Checksum != digest(base[:boundary+1]) || manifest.Version != 2 || manifest.System == 0 ||
		strconv.FormatUint(manifest.System, 10) != x.SystemID || len(manifest.Ranges) != 1 || manifest.Ranges[0].Timeline != x.Timeline {
		return errors.New("unverified base backup manifest")
	}
	from, err := verifiedLSN(manifest.Ranges[0].Start)
	if err != nil {
		return errors.New("invalid base WAL start")
	}
	end, err := verifiedLSN(manifest.Ranges[0].End)
	if err != nil || from >= end || end > id.XLogPos || end < start || uint64(end-start) >= x.SegmentSize {
		return errors.New("base backup does not cover start LSN")
	}
	// Slot yalnız doğrulanması zorunlu alt sınırı belirler. Kaynakta
	// bulunmayan bir önceki segment arşivden kanıtlanmadan atlanamaz.
	a.next, a.flush, a.previous = start, 0, digest(a.raw)
	for a.next < restart && uint64(restart-a.next) >= x.SegmentSize {
		if err = a.verifySegment(ctx, nil); err != nil {
			return err
		}
	}
	return nil
}

// pglogrepl boş apply alanını write ile doldurur. Arşivci replay
// yapmadığından üçüncü konum her durumda sıfır olarak kodlanır.
func (a *verifiedArchive) feedback(ctx context.Context, conn *pgconn.PgConn) error {
	if err := a.checkAnchor(ctx); err != nil {
		return err
	}
	data := make([]byte, 34)
	data[0] = pglogrepl.StandbyStatusUpdateByteID
	binary.BigEndian.PutUint64(data[1:], uint64(a.flush))
	binary.BigEndian.PutUint64(data[9:], uint64(a.flush))
	binary.BigEndian.PutUint64(data[25:], uint64(time.Now().UnixMicro()-946684800000000))
	msg, err := (&pgproto3.CopyData{Data: data}).Encode(nil)
	if err != nil {
		return err
	}
	return conn.Frontend().SendUnbufferedEncodedCopyData(msg)
}

// Her makbuzun ilk bağı yetki belgesinin, sonrakiler bir önceki
// makbuzun tam baytlarının özetidir. Arşiv listesi veya ETag kullanılmaz.
type segmentReceipt struct {
	Version  int    `json:"version"`
	Previous string `json:"previous_sha256"`
	Key      string `json:"wal_key"`
	WAL      string `json:"wal_sha256"`
	Stored   string `json:"stored_sha256"`
	End      string `json:"end_lsn"`
}

func (a *verifiedArchive) create(ctx context.Context, key string, data []byte) error {
	err := storage.CreateObject(ctx, a.root, key, data)
	// Tam GET karşılaştırması zorunlu.
	if errors.Is(err, storage.ErrObjectAlreadyExists) {
		return nil
	}
	return err
}

func (a *verifiedArchive) publish(ctx context.Context, seg *WalSegment) error {
	if seg.StartLSN != a.next || seg.TimeLine != a.anchor.Timeline || seg.walSegmentBytes != a.anchor.SegmentSize || !seg.isComplete() {
		return errors.New("unexpected WAL position or partial segment")
	}
	if err := a.checkAnchor(ctx); err != nil {
		return err
	}
	return a.verifySegment(ctx, seg.data)
}

func (a *verifiedArchive) validHeader(data []byte) bool {
	// 64 bit PostgreSQL uzun sayfa başlığı. Eski daldan kopyalanmış
	// ilk sayfa için otomatik zaman çizgisi geçişi desteklenmiyor.
	le := binary.LittleEndian
	return uint64(len(data)) == a.anchor.SegmentSize && len(data) >= 40 &&
		a.magic != 0 && le.Uint16(data) == a.magic && le.Uint32(data[36:]) == 8192 && le.Uint16(data[2:])&2 != 0 &&
		le.Uint32(data[4:]) == a.anchor.Timeline && le.Uint64(data[8:]) == uint64(a.next) &&
		strconv.FormatUint(le.Uint64(data[24:]), 10) == a.anchor.SystemID &&
		uint64(le.Uint32(data[32:])) == a.anchor.SegmentSize
}

// Kaynak nil ise yalnız eski ve eksiksiz zinciri denetle. Bu yolda
// bulunamayan makbuz veya dosya yeniden oluşturulamaz.
func (a *verifiedArchive) verifySegment(ctx context.Context, source []byte) error {
	size := a.anchor.SegmentSize
	end := a.next + pglogrepl.LSN(size)
	if end <= a.next {
		return errors.New("WAL position overflow")
	}
	name := formatWALFileName(a.anchor.Timeline, uint64(a.next)/size)
	key := utility.WalPath + utility.AddFileExtension(name, a.compressor.FileExtension())
	receiptKey := "wal-verify/" + name + ".json"
	if source != nil {
		if !a.validHeader(source) {
			return errors.New("invalid source WAL header")
		}
		reader := internal.CompressAndEncrypt(ctx, bytes.NewReader(source), a.compressor, internal.ConfigureCrypter())
		encoded, err := io.ReadAll(reader)
		if err = errors.Join(err, reader.Close()); err != nil {
			return err
		}
		if err = a.create(ctx, key, encoded); err != nil {
			return err
		}
	}
	stored, err := a.read(ctx, key, int64(2*size))
	if err != nil {
		return err
	}
	decrypted, err := internal.DecryptBytes(ctx, bytes.NewReader(stored))
	if err != nil {
		return err
	}
	decoder := compression.GetDecompressorByCompressor(a.compressor)
	if decoder == nil {
		return errors.New("missing WAL decoder")
	}
	reader, err := decoder.Decompress(decrypted)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(reader, int64(size)+1))
	if err = errors.Join(err, reader.Close()); err != nil {
		return err
	}
	// Şifre çözümünün son doğrulama hatasını da gör.
	if _, err = io.Copy(io.Discard, decrypted); err != nil {
		return err
	}
	if !a.validHeader(data) || source != nil && !bytes.Equal(source, data) {
		return errors.New("remote WAL differs from source")
	}
	receipt := segmentReceipt{Version: 1, Previous: a.previous, Key: key, WAL: digest(data), Stored: digest(stored), End: end.String()}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	if source != nil {
		if err = a.create(storage.WithMetadataStorageClass(ctx), receiptKey, raw); err != nil {
			return err
		}
	}
	saved, err := a.read(ctx, receiptKey, int64(len(raw)))
	if err != nil {
		return err
	}
	if !bytes.Equal(saved, raw) {
		return errors.New("remote WAL receipt mismatch")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	a.previous, a.next, a.flush = digest(raw), end, end
	return nil
}
