package desktop

import (
	"bytes"
	"testing"
)

// buildReq 拼一个合法的 RDCleanPath 请求，模拟浏览器端 IronRDP 发来的首帧。
func buildReq(dest string, x224 []byte) []byte {
	body := make([]byte, 0, 64)
	body = append(body, derCtx(ctxVersion, derInt(rcpVersion))...)
	body = append(body, derCtx(ctxDestination, derUTF8(dest))...)
	body = append(body, derCtx(ctxX224PDU, derOctets(x224))...)
	return derTag(tagSequence, body)
}

// rcpFields 把 RDCleanPath 的 SEQUENCE 拆成 标签号 → 内层 TLV。
func rcpFields(t *testing.T, pdu []byte) map[int]tlv {
	t.Helper()
	outer, err := readTLV(pdu, 0)
	if err != nil {
		t.Fatalf("解析外层失败: %v", err)
	}
	if outer.tag != tagSequence {
		t.Fatalf("外层应为 SEQUENCE，实际 0x%02x", outer.tag)
	}
	out := map[int]tlv{}
	for off := 0; off < len(outer.val); {
		f, err := readTLV(outer.val, off)
		if err != nil {
			t.Fatalf("解析字段失败: %v", err)
		}
		off += f.n
		inner, err := readTLV(f.val, 0)
		if err != nil {
			t.Fatalf("解析字段内层失败: %v", err)
		}
		out[int(f.tag&0x1f)] = inner
	}
	return out
}

func TestCleanPathRequestRoundTrip(t *testing.T) {
	x224 := []byte{0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	req, err := ParseCleanPathRequest(buildReq("192.0.2.20:3389", x224))
	if err != nil {
		t.Fatalf("解析合法请求失败: %v", err)
	}
	if req.Destination != "192.0.2.20:3389" {
		t.Fatalf("destination 不符: %q", req.Destination)
	}
	if !bytes.Equal(req.X224, x224) {
		t.Fatalf("x224 不符: %x", req.X224)
	}
}

func TestCleanPathRequestRejects(t *testing.T) {
	x224 := []byte{0x0e, 0x00, 0x00, 0x00}

	badVersion := derTag(tagSequence, concat(
		derCtx(ctxVersion, derInt(1234)),
		derCtx(ctxDestination, derUTF8("192.0.2.20:3389")),
		derCtx(ctxX224PDU, derOctets(x224)),
	))
	noX224 := derTag(tagSequence, concat(
		derCtx(ctxVersion, derInt(rcpVersion)),
		derCtx(ctxDestination, derUTF8("192.0.2.20:3389")),
	))
	notSeq := derTag(tagOctets, []byte{1, 2, 3})
	truncated := buildReq("192.0.2.20:3389", x224)
	truncated = truncated[:len(truncated)-3]
	plain := derTag(tagSequence, concat(
		derTag(tagInteger, []byte{0x0d, 0x3e}), // 非上下文标签
	))

	for name, b := range map[string][]byte{
		"版本不符": badVersion, "缺 x224": noX224, "外层非 SEQUENCE": notSeq,
		"截断": truncated, "裸标签": plain, "空": nil,
	} {
		if _, err := ParseCleanPathRequest(b); err == nil {
			t.Fatalf("%s 应解析失败", name)
		}
	}
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestBuildCleanPathResponse(t *testing.T) {
	certs := [][]byte{{0xaa, 0xbb, 0xcc}, {0xdd}}
	x224 := []byte{0x03, 0x00, 0x00, 0x13}
	resp := BuildCleanPathResponse("192.0.2.20:3389", x224, certs)

	f := rcpFields(t, resp)
	if intVal(f[ctxVersion].val) != rcpVersion {
		t.Fatalf("version 字段不符: %x", f[ctxVersion].val)
	}
	if !bytes.Equal(f[ctxX224PDU].val, x224) {
		t.Fatalf("x224 字段不符: %x", f[ctxX224PDU].val)
	}
	if string(f[ctxServerAddr].val) != "192.0.2.20:3389" {
		t.Fatalf("server_addr 不符: %q", f[ctxServerAddr].val)
	}
	chain := f[ctxServerCerts]
	if chain.tag != tagSequence {
		t.Fatalf("证书链应为 SEQUENCE，实际 0x%02x", chain.tag)
	}
	var got [][]byte
	for off := 0; off < len(chain.val); {
		e, err := readTLV(chain.val, off)
		if err != nil {
			t.Fatalf("解析证书链失败: %v", err)
		}
		off += e.n
		got = append(got, e.val)
	}
	if len(got) != len(certs) {
		t.Fatalf("证书数量不符: %d", len(got))
	}
	for i := range certs {
		if !bytes.Equal(got[i], certs[i]) {
			t.Fatalf("第 %d 张证书不符", i)
		}
	}
}

func TestBuildCleanPathError(t *testing.T) {
	f := rcpFields(t, BuildCleanPathError(1, 502))
	if intVal(f[ctxVersion].val) != rcpVersion {
		t.Fatal("错误 PDU 应带版本号")
	}
	// rcpFields 已剥掉 EXPLICIT 外层，f[ctxError] 就是 RDCleanPathError 的 SEQUENCE
	errSeq := f[ctxError]
	if errSeq.tag != tagSequence {
		t.Fatalf("error 字段应为 SEQUENCE，实际 0x%02x", errSeq.tag)
	}
	ef := map[int]tlv{}
	for off := 0; off < len(errSeq.val); {
		x, err := readTLV(errSeq.val, off)
		if err != nil {
			t.Fatalf("解析 error 字段失败: %v", err)
		}
		off += x.n
		inner, _ := readTLV(x.val, 0)
		ef[int(x.tag&0x1f)] = inner
	}
	if intVal(ef[errCtxCode].val) != 1 || intVal(ef[errCtxStatus].val) != 502 {
		t.Fatalf("错误码/HTTP 状态不符: %+v", ef)
	}

	// httpStatus<=0 时不带该字段
	f2 := rcpFields(t, BuildCleanPathError(2, 0))
	errSeq2 := f2[ctxError]
	count := 0
	for off := 0; off < len(errSeq2.val); {
		x, _ := readTLV(errSeq2.val, off)
		off += x.n
		count++
	}
	if count != 1 {
		t.Fatalf("无 httpStatus 时应只有 1 个字段，实际 %d", count)
	}
}

func TestDestinationHostPort(t *testing.T) {
	cases := map[string]string{
		"192.0.2.20:3389":  "192.0.2.20:3389",
		"192.0.2.20":       "192.0.2.20:3389",
		"[2001:db8::1]:3390": "[2001:db8::1]:3390",
		"win01.corp:3389":  "win01.corp:3389",
		"":                 "",
	}
	for in, want := range cases {
		if got := destinationHostPort(in); got != want {
			t.Fatalf("destinationHostPort(%q)=%q，期望 %q", in, got, want)
		}
	}
}