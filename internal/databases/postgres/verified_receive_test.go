package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pglogrepl"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/require"
	"github.com/wal-g/wal-g/internal/compression/lz4"
	"github.com/wal-g/wal-g/pkg/storages/fs"
	"github.com/wal-g/wal-g/pkg/storages/memory"
	"github.com/wal-g/wal-g/pkg/storages/storage"
)

// Sunucu ilk bildirimi herhangi bir WAL baytı göndermeden yakalar.
func TestDogrulanmisIlkBildirim(t *testing.T) {
	for _, son := range []uint64{0, 128} {
		t.Run(fmt.Sprint(son), func(t *testing.T) { ilkBildirim(t, son, false) })
	}
	t.Run("zaman çizgisi bitti", func(t *testing.T) { ilkBildirim(t, 128, true) })
}

func ilkBildirim(t *testing.T, son uint64, dalSonu bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	cfg, err := pgconn.ParseConfig("host=127.0.0.1 user=test dbname=test sslmode=disable")
	require.NoError(t, err)
	cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) { return client, nil }
	feedback := make(chan []byte, 2)
	go func() {
		defer server.Close()
		b := pgproto3.NewBackend(server, server)
		if _, err := b.ReceiveStartupMessage(); err != nil {
			return
		}
		b.Send(&pgproto3.AuthenticationOk{})
		b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if b.Flush() != nil {
			return
		}
		for i := 0; i < 2; i++ {
			msg, err := b.Receive()
			if err != nil {
				return
			}
			feedback <- append([]byte(nil), msg.(*pgproto3.CopyData).Data...)
			if i == 0 {
				ping := make([]byte, 18)
				ping[0] = 'k'
				binary.BigEndian.PutUint64(ping[1:], 4096)
				ping[17] = 1
				b.Send(&pgproto3.CopyData{Data: ping})
				if b.Flush() != nil {
					return
				}
			}
		}
		if dalSonu {
			b.Send(&pgproto3.CopyDone{})
			_ = b.Flush()
			return
		}
		wal := make([]byte, 25+64)
		wal[0] = 'w'
		binary.BigEndian.PutUint64(wal[1:], 128)
		b.Send(&pgproto3.CopyData{Data: wal})
		_ = b.Flush()
	}()
	conn, err := pgconn.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	seg := NewWalSegment(1, 128, 64)
	a := &verifiedArchive{magic: 0xD118, root: memory.NewFolder("", memory.NewKVS()), file: t.TempDir() + "/anchor", raw: []byte("test")}
	require.NoError(t, os.WriteFile(a.file, a.raw, 0600))
	require.NoError(t, a.root.PutObject(ctx, anchorKey, bytes.NewReader(a.raw)))
	a.flush = pglogrepl.LSN(son)
	result, err := seg.stream(ctx, conn, time.Second, a)
	if dalSonu {
		require.Error(t, err)
		require.Equal(t, ProcessMessageCopyDone, result)
	} else {
		require.NoError(t, err)
	}
	for range 2 {
		data := <-feedback
		require.Len(t, data, 34)
		require.Equal(t, byte('r'), data[0])
		require.Equal(t, son, binary.BigEndian.Uint64(data[1:]))
		require.Equal(t, son, binary.BigEndian.Uint64(data[9:]))
		require.Zero(t, binary.BigEndian.Uint64(data[17:]))
	}
}

const testSystem = uint64(18000000000000000001)
const testStart = pglogrepl.LSN(0x100000000)

func testManifest(ranges string) []byte {
	first := fmt.Sprintf("{\"PostgreSQL-Backup-Manifest-Version\": 2,\n\"System-Identifier\": %d,\n\"Files\": [],\n\"WAL-Ranges\": [%s],\n", testSystem, ranges)
	return []byte(first + "\"Manifest-Checksum\": \"" + digest([]byte(first)) + "\"}\n")
}

func testSource() pglogrepl.IdentifySystemResult {
	return pglogrepl.IdentifySystemResult{SystemID: fmt.Sprint(testSystem), Timeline: 1, XLogPos: testStart + pglogrepl.LSN(4*WalSegmentSize)}
}

func testArchive(t *testing.T) *verifiedArchive {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Yerel arşiv deneyi dosya ve dizin eşitlemesi gerektirir")
	}
	a := &verifiedArchive{magic: 0xD118, root: fs.NewFolder(t.TempDir(), ""), compressor: lz4.Compressor{}, file: t.TempDir() + "/anchor"}
	base := testManifest(`{"Timeline":1,"Start-LSN":"0/FF000028","End-LSN":"1/1000"}`)
	a.anchor = receiveAnchor{SystemID: fmt.Sprint(testSystem), Timeline: 1, Epoch: 4, Slot: "slot", SegmentSize: WalSegmentSize, Start: "1/0", BaseKey: "backup_manifest", BaseSHA: digest(base)}
	a.raw = mustJSON(t, a.anchor)
	require.NoError(t, os.WriteFile(a.file, a.raw, 0600))
	for k, v := range map[string][]byte{anchorKey: a.raw, a.anchor.BaseKey: base} {
		require.NoError(t, a.root.PutObject(t.Context(), k, bytes.NewReader(v)))
	}
	return a
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func testSegment(a *verifiedArchive) *WalSegment {
	s := NewWalSegment(1, a.next, WalSegmentSize)
	s.writeIndex = len(s.data)
	b := binary.LittleEndian
	b.PutUint16(s.data, 0xD118)
	b.PutUint16(s.data[2:], 2)
	b.PutUint32(s.data[4:], 1)
	b.PutUint64(s.data[8:], uint64(a.next))
	b.PutUint64(s.data[24:], testSystem)
	b.PutUint32(s.data[32:], uint32(WalSegmentSize))
	b.PutUint32(s.data[36:], 8192)
	return s
}

func TestDogrulanmisBaslangicVeYenidenBaglanma(t *testing.T) {
	ctx := t.Context()
	a := testArchive(t)
	empty := *a
	src := testSource()
	require.Error(t, a.resume(ctx, src, 0))
	require.Error(t, a.resume(ctx, src, src.XLogPos+1))
	require.Error(t, a.resume(ctx, src, src.XLogPos))
	require.Zero(t, a.flush)
	require.NoError(t, a.resume(ctx, src, testStart-1))
	require.Zero(t, a.flush)
	first := testSegment(a)
	require.NoError(t, a.publish(ctx, first))
	require.Equal(t, first.endLSN, a.flush)
	// Geri kalmış slot aynı dosyayı yeniden gönderir. Çakışan içerik reddedilir.
	replay := empty
	require.NoError(t, replay.resume(ctx, src, testStart))
	require.NoError(t, replay.publish(ctx, first))
	first.data[50]++
	conflict := empty
	require.NoError(t, conflict.resume(ctx, src, testStart))
	require.Error(t, conflict.publish(ctx, first))
	require.Zero(t, conflict.flush)
	require.NoError(t, a.publish(ctx, testSegment(a)))
	require.NoError(t, empty.resume(ctx, src, a.flush))
	require.Equal(t, a.flush, empty.flush)
	require.Equal(t, a.previous, empty.previous)
	// Aradaki makbuz silinirse sonraki sağlam segment yetki sağlamaz.
	require.NoError(t, a.root.PutObject(ctx, "wal-verify/"+first.Name()+".json", strings.NewReader("broken")))
	require.Error(t, empty.resume(ctx, src, a.flush))
	require.Zero(t, empty.flush)
}

func TestDogrulanmisKaynakVeManifest(t *testing.T) {
	for _, ad := range []string{"kimlik", "zaman çizgisi", "sıfır nesil", "boyut", "yanlış başlangıç", "uzak yetki", "yerel yetki", "manifest özeti", "iç sağlama", "çoklu dal", "başlangıç soneki", "bitiş soneki", "bitiş taşması"} {
		t.Run(ad, func(t *testing.T) {
			a := testArchive(t)
			ctx := t.Context()
			src := testSource()
			switch ad {
			case "kimlik":
				src.SystemID = "1"
			case "zaman çizgisi":
				src.Timeline++
			case "sıfır nesil":
				a.anchor.Epoch = 0
			case "boyut":
				a.anchor.SegmentSize *= 2
			case "yanlış başlangıç":
				a.anchor.Start = "1/1000000"
			case "uzak yetki":
				require.NoError(t, a.root.PutObject(ctx, anchorKey, strings.NewReader("changed")))
			case "yerel yetki":
				require.NoError(t, os.WriteFile(a.file, []byte("changed"), 0600))
			case "manifest özeti":
				a.anchor.BaseSHA = ""
			case "iç sağlama", "çoklu dal", "başlangıç soneki", "bitiş soneki", "bitiş taşması":
				r := `{"Timeline":1,"Start-LSN":"0/FF000028","End-LSN":"1/1000"}`
				if ad == "çoklu dal" {
					r += "," + r
				}
				switch ad {
				case "başlangıç soneki":
					r = strings.Replace(r, "0/FF000028", "0/FF000028xyz", 1)
				case "bitiş soneki":
					r = strings.Replace(r, "1/1000", "1/1000xyz", 1)
				case "bitiş taşması":
					r = strings.Replace(r, "1/1000", "0/100001000", 1)
				}
				bad := testManifest(r)
				if ad == "iç sağlama" {
					bad = bytes.Replace(bad, []byte("1/1000"), []byte("1/1001"), 1)
				}
				a.anchor.BaseSHA = digest(bad)
				require.NoError(t, a.root.PutObject(ctx, a.anchor.BaseKey, bytes.NewReader(bad)))
			}
			require.Error(t, a.resume(ctx, src, testStart))
			require.Zero(t, a.flush)
		})
	}
}

type testWrite struct {
	storage.Folder
	write func(context.Context, string, []byte) error
}

func (f testWrite) CreateObject(ctx context.Context, k string, data []byte) error {
	return f.write(ctx, k, data)
}

func TestDogrulanmisYazimKesintileri(t *testing.T) {
	for _, ad := range []string{"veri", "makbuz", "yanıt kayıp", "yanlış GET", "makbuz gecikmesi"} {
		t.Run(ad, func(t *testing.T) {
			a := testArchive(t)
			ctx := t.Context()
			require.NoError(t, a.resume(ctx, testSource(), testStart))
			root := a.root
			blocked, release := make(chan struct{}), make(chan struct{})
			a.root = testWrite{root, func(c context.Context, key string, data []byte) error {
				receipt := strings.HasSuffix(key, ".json")
				if storage.MetadataStorageClassRequested(c) != receipt {
					t.Error("depolama sınıfı yanlış")
				}
				if (ad == "veri" && !receipt) || (ad == "makbuz" && receipt) {
					return io.ErrUnexpectedEOF
				}
				if ad == "makbuz gecikmesi" && receipt {
					close(blocked)
					<-release
				}
				if ad == "yanlış GET" && !receipt {
					data = []byte("broken")
				}
				err := storage.CreateObject(c, root, key, data)
				if ad == "yanıt kayıp" && err == nil {
					return context.DeadlineExceeded
				}
				return err
			}}
			seg := testSegment(a)
			done := make(chan error, 1)
			go func() { done <- a.publish(ctx, seg) }()
			if ad == "makbuz gecikmesi" {
				select {
				case <-blocked:
				case err := <-done:
					t.Fatalf("erken dönüş %v", err)
				case <-time.After(5 * time.Second):
					t.Fatal("makbuz beklenmedi")
				}
				require.Zero(t, a.flush)
				close(release)
				require.NoError(t, <-done)
				require.Equal(t, seg.endLSN, a.flush)
			} else {
				err := <-done
				require.Error(t, err)
				require.Zero(t, a.flush)
				if ad == "yanıt kayıp" {
					require.True(t, errors.Is(err, context.DeadlineExceeded))
					a.root = root
					require.NoError(t, a.publish(ctx, seg))
				}
			}
		})
	}
}

func TestDogrulanmisZincirdeEksikVeriVeYarimDosya(t *testing.T) {
	ctx := t.Context()
	a := testArchive(t)
	require.NoError(t, a.resume(ctx, testSource(), testStart))
	seg := testSegment(a)
	seg.writeIndex--
	require.Error(t, a.publish(ctx, seg))
	seg.writeIndex++
	seg.data[24]++
	require.Error(t, a.publish(ctx, seg))
	seg.data[24]--
	require.Zero(t, a.flush)
	require.NoError(t, a.publish(ctx, seg))
	key := "wal_005/" + seg.Name() + ".lz4"
	obj, err := a.root.StatObject(ctx, key)
	require.NoError(t, err)
	require.NoError(t, a.root.DeleteObjects(ctx, []storage.Object{obj}))
	require.Error(t, a.resume(ctx, testSource(), seg.endLSN))
	require.Zero(t, a.flush)
}

func TestDogrulanmisIptalVeYetkiKaybi(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	a := testArchive(t)
	require.NoError(t, a.resume(ctx, testSource(), testStart))
	cancel()
	require.ErrorIs(t, a.feedback(ctx, nil), context.Canceled)
	require.NoError(t, os.WriteFile(a.file, []byte("changed"), 0600))
	require.ErrorContains(t, a.feedback(t.Context(), nil), "anchor changed")
}

func TestDogrulanmisSlotAdi(t *testing.T) {
	for _, ad := range []string{"WalG", "", "a b", strings.Repeat("a", 64)} {
		require.False(t, receiveAnchor{Slot: ad}.matchesSlot(ad))
	}
	require.False(t, receiveAnchor{Slot: "walg"}.matchesSlot("other"))
	require.True(t, receiveAnchor{Slot: "walg_1"}.matchesSlot("walg_1"))
}

func TestDogrulanmisUzunSayfaBasligi(t *testing.T) {
	ctx := t.Context()
	a := testArchive(t)
	require.NoError(t, a.resume(ctx, testSource(), testStart))
	seg := testSegment(a)
	for _, tc := range []struct {
		magic uint16
		block uint32
	}{{0xffff, 8192}, {0xD116, 8192}, {0xD118, 0}, {0xD118, 4096}} {
		binary.LittleEndian.PutUint16(seg.data, tc.magic)
		binary.LittleEndian.PutUint32(seg.data[36:], tc.block)
		require.Error(t, a.publish(ctx, seg))
		require.Zero(t, a.flush)
		exists, err := a.root.Exists(ctx, "wal-verify/"+seg.Name()+".json")
		require.NoError(t, err)
		require.False(t, exists)
	}
	a.magic = 0xD116
	binary.LittleEndian.PutUint16(seg.data, 0xD116)
	binary.LittleEndian.PutUint32(seg.data[36:], 8192)
	require.NoError(t, a.publish(ctx, seg))
}

func TestDogrulanmisYerelDosyaEsitlemeHatasi(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "wal")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	require.Error(t, syncLocalRead(f))
	opened, err := os.Open(f.Name())
	require.NoError(t, err)
	defer opened.Close()
	if runtime.GOOS == "windows" {
		require.ErrorContains(t, syncLocalRead(opened), "unsupported on Windows")
		return
	}
	require.NoError(t, syncLocalRead(opened))
}
