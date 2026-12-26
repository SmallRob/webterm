// Package desktop 提供浏览器端远程桌面（RDP / VNC）的 WebSocket 桥接。
//
// 浏览器不能直接建立 TCP，所以由网关代连目标机并把字节流搬进 WebSocket：
//   - RDP：浏览器里的 IronRDP(WASM) 先发一个 RDCleanPath 握手 PDU，网关按其中的
//     X.224 请求完成 TCP→X.224→TLS 握手，把 X.224 响应与服务器证书链回填进响应 PDU，
//     之后在同一条 WebSocket 上中继 TLS 字节；
//   - VNC：RFB 是服务端先说话的纯 TCP 协议，网关只做透明字节管道，版本/安全类型/编码
//     协商全部由浏览器里的 noVNC 完成。
//
// RDCleanPath 是「RDP Clean Path」草案里的 ASN.1 DER 结构，本文件只实现握手需要的
// 三个 PDU（请求、响应、错误）。
package desktop

import (
	"errors"
	"fmt"
)

const rcpVersion = 3390 // 3389 + 1

// ASN.1 通用标签。
const (
	tagSequence = 0x30
	tagInteger  = 0x02
	tagOctets   = 0x04
	tagUTF8     = 0x0c
)

// RDCleanPath 各字段的上下文标签号（EXPLICIT 标记，外层字节为 0xa0|n）。
const (
	ctxVersion     = 0 // INTEGER
	ctxError       = 1 // RDCleanPathError
	ctxDestination = 2 // UTF8String
	ctxProxyAuth   = 3 // UTF8String
	ctxPreconnBlob = 5 // UTF8String
	ctxX224PDU     = 6 // OCTET STRING
	ctxServerCerts = 7 // SEQUENCE OF OCTET STRING
	ctxServerAddr  = 9 // UTF8String

	// RDCleanPathError 内部字段
	errCtxCode   = 0 // INTEGER errorCode
	errCtxStatus = 1 // INTEGER httpStatusCode（可选）
)

// CleanPathRequest 是浏览器发来的 RDCleanPath 握手请求。
type CleanPathRequest struct {
	Destination       string
	ProxyAuth         string
	PreconnectionBlob string
	X224              []byte
}

// ---------- DER 编码 ----------

func derLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v & 0xff)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func derTag(tag byte, content []byte) []byte {
	out := make([]byte, 0, 1+len(derLength(len(content)))+len(content))
	out = append(out, tag)
	out = append(out, derLength(len(content))...)
	return append(out, content...)
}

func derInt(v int64) []byte {
	if v == 0 {
		return derTag(tagInteger, []byte{0})
	}
	var body []byte
	for u := uint64(v); u > 0; u >>= 8 {
		body = append([]byte{byte(u & 0xff)}, body...)
	}
	// 最高位为 1 时补 0x00，避免被当作负数
	if body[0]&0x80 != 0 {
		body = append([]byte{0}, body...)
	}
	return derTag(tagInteger, body)
}

func derCtx(n int, inner []byte) []byte { return derTag(byte(0xa0|n), inner) }
func derOctets(b []byte) []byte         { return derTag(tagOctets, b) }
func derUTF8(s string) []byte           { return derTag(tagUTF8, []byte(s)) }

// ---------- DER 解码 ----------

type tlv struct {
	tag byte
	val []byte
	n   int
}

func readLen(buf []byte, off int) (int, int, error) {
	if off >= len(buf) {
		return 0, 0, errors.New("DER 长度越界")
	}
	b := buf[off]
	if b < 0x80 {
		return int(b), 1, nil
	}
	k := int(b & 0x7f)
	if k == 0 || k > 4 || off+1+k > len(buf) {
		return 0, 0, errors.New("DER 不支持的长度编码")
	}
	n := 0
	for i := 0; i < k; i++ {
		n = n<<8 | int(buf[off+1+i])
	}
	return n, 1 + k, nil
}

func readTLV(buf []byte, off int) (tlv, error) {
	if off >= len(buf) {
		return tlv{}, errors.New("DER 越界")
	}
	tag := buf[off]
	l, used, err := readLen(buf, off+1)
	if err != nil {
		return tlv{}, err
	}
	start := off + 1 + used
	if l < 0 || start+l > len(buf) {
		return tlv{}, errors.New("DER 长度越界")
	}
	return tlv{tag: tag, val: buf[start : start+l], n: 1 + used + l}, nil
}

// intVal 按无符号大端把 INTEGER 内容转成 int64（版本号等字段均为正数）。
func intVal(b []byte) int64 {
	var v int64
	for _, c := range b {
		v = v<<8 | int64(c)
	}
	return v
}

// ParseCleanPathRequest 解析浏览器发来的 RDCleanPath 请求 PDU。
func ParseCleanPathRequest(b []byte) (*CleanPathRequest, error) {
	outer, err := readTLV(b, 0)
	if err != nil {
		return nil, fmt.Errorf("RDCleanPath 请求: %w", err)
	}
	if outer.tag != tagSequence {
		return nil, fmt.Errorf("RDCleanPath 请求: 外层应为 SEQUENCE，实际 0x%02x", outer.tag)
	}
	req := &CleanPathRequest{}
	version := int64(-1)
	for off := 0; off < len(outer.val); {
		field, err := readTLV(outer.val, off)
		if err != nil {
			return nil, fmt.Errorf("RDCleanPath 请求: %w", err)
		}
		off += field.n
		if field.tag&0xe0 != 0xa0 {
			return nil, fmt.Errorf("RDCleanPath 请求: 意外标签 0x%02x", field.tag)
		}
		tagNum := int(field.tag & 0x1f)
		inner, err := readTLV(field.val, 0)
		if err != nil {
			return nil, fmt.Errorf("RDCleanPath 请求: 字段 [%d] %w", tagNum, err)
		}
		switch tagNum {
		case ctxVersion:
			version = intVal(inner.val)
		case ctxDestination:
			req.Destination = string(inner.val)
		case ctxProxyAuth:
			req.ProxyAuth = string(inner.val)
		case ctxPreconnBlob:
			req.PreconnectionBlob = string(inner.val)
		case ctxX224PDU:
			req.X224 = append([]byte(nil), inner.val...)
		}
	}
	if version != rcpVersion {
		return nil, fmt.Errorf("RDCleanPath 请求: 版本 %d 不受支持（期望 %d）", version, rcpVersion)
	}
	if len(req.X224) == 0 {
		return nil, errors.New("RDCleanPath 请求: 缺少 x224_connection_pdu")
	}
	return req, nil
}

// BuildCleanPathResponse 构造 RDCleanPath 响应：回填 X.224 响应、服务器证书链与实际连接地址。
func BuildCleanPathResponse(serverAddr string, x224 []byte, certs [][]byte) []byte {
	body := make([]byte, 0, 256+len(x224))
	body = append(body, derCtx(ctxVersion, derInt(rcpVersion))...)
	body = append(body, derCtx(ctxX224PDU, derOctets(x224))...)
	chain := make([]byte, 0, 1024)
	for _, c := range certs {
		chain = append(chain, derOctets(c)...)
	}
	body = append(body, derCtx(ctxServerCerts, derTag(tagSequence, chain))...)
	body = append(body, derCtx(ctxServerAddr, derUTF8(serverAddr))...)
	return derTag(tagSequence, body)
}

// BuildCleanPathError 构造 RDCleanPath 错误 PDU（code: 1 通用 / 2 协商；httpStatus<=0 时不带该字段）。
func BuildCleanPathError(code int64, httpStatus int64) []byte {
	errBody := make([]byte, 0, 16)
	errBody = append(errBody, derCtx(errCtxCode, derInt(code))...)
	if httpStatus > 0 {
		errBody = append(errBody, derCtx(errCtxStatus, derInt(httpStatus))...)
	}
	body := make([]byte, 0, 32)
	body = append(body, derCtx(ctxVersion, derInt(rcpVersion))...)
	body = append(body, derCtx(ctxError, derTag(tagSequence, errBody))...)
	return derTag(tagSequence, body)
}