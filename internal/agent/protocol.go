package agent

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	DefaultPort       = 47900
	HeaderTokenName   = "X-PathProbe-Token"
	UDPHeaderSize     = 28
	MaxUDPPacketBytes = 1600
)

var packetMagic = [4]byte{'P', 'P', 'v', '2'}

// PacketType identifies the purpose of a UDP probe datagram.
type PacketType uint8

const (
	PacketPMTU     PacketType = 1
	PacketPMTUACK  PacketType = 2
	PacketUDPProbe PacketType = 3
	PacketUDPEcho  PacketType = 4
)

// Packet flags carried in UDPHeader.Flags.
const (
	FlagEchoFullPayload uint8 = 1 << 0
)

// UDPHeader is the fixed 28-byte authenticated header at the start of every UDP datagram.
//
// Layout:
//
//	[0..3]   Magic ("PPv2")
//	[4]      Type
//	[5]      Flags
//	[6..7]   SizeField (client payload length or server-observed total UDP bytes)
//	[8..11]  Seq (uint32, big-endian)
//	[12..19] ClientSendUnixNano (int64, big-endian)
//	[20..27] HMAC-SHA256 truncated to 8 bytes over bytes [0..19] keyed by token
type UDPHeader struct {
	Type               PacketType
	Flags              uint8
	SizeField          uint16
	Seq                uint32
	ClientSendUnixNano int64
}

var (
	ErrShortPacket = errors.New("udp packet shorter than header")
	ErrBadMagic    = errors.New("invalid udp packet magic")
	ErrBadAuth     = errors.New("invalid udp packet authentication tag")
)

// EncodeUDPPacket writes an authenticated UDP datagram of totalSize bytes (at least UDPHeaderSize).
func EncodeUDPPacket(token string, hdr UDPHeader, totalSize int) ([]byte, error) {
	if totalSize < UDPHeaderSize {
		return nil, fmt.Errorf("packet size %d smaller than header %d", totalSize, UDPHeaderSize)
	}
	if totalSize > MaxUDPPacketBytes {
		return nil, fmt.Errorf("packet size %d exceeds maximum %d", totalSize, MaxUDPPacketBytes)
	}

	buf := make([]byte, totalSize)
	copy(buf[0:4], packetMagic[:])
	buf[4] = byte(hdr.Type)
	buf[5] = hdr.Flags
	binary.BigEndian.PutUint16(buf[6:8], hdr.SizeField)
	binary.BigEndian.PutUint32(buf[8:12], hdr.Seq)
	binary.BigEndian.PutUint64(buf[12:20], uint64(hdr.ClientSendUnixNano))

	tag := computeTag(token, buf[:20])
	copy(buf[20:28], tag[:])

	// Deterministic non-zero fill makes packet boundaries easier to inspect in captures
	// and avoids all-zero runs that some middleboxes treat specially.
	for i := UDPHeaderSize; i < totalSize; i++ {
		buf[i] = byte((i*31 + int(hdr.Seq)) & 0xff)
	}
	return buf, nil
}

// DecodeUDPPacket verifies magic and HMAC-SHA256 tag and returns the parsed header.
func DecodeUDPPacket(token string, data []byte) (UDPHeader, error) {
	if len(data) < UDPHeaderSize {
		return UDPHeader{}, ErrShortPacket
	}
	if data[0] != packetMagic[0] || data[1] != packetMagic[1] || data[2] != packetMagic[2] || data[3] != packetMagic[3] {
		return UDPHeader{}, ErrBadMagic
	}

	expected := computeTag(token, data[:20])
	if !hmac.Equal(data[20:28], expected[:]) {
		return UDPHeader{}, ErrBadAuth
	}

	return UDPHeader{
		Type:               PacketType(data[4]),
		Flags:              data[5],
		SizeField:          binary.BigEndian.Uint16(data[6:8]),
		Seq:                binary.BigEndian.Uint32(data[8:12]),
		ClientSendUnixNano: int64(binary.BigEndian.Uint64(data[12:20])),
	}, nil
}

func computeTag(token string, headerPrefix []byte) [8]byte {
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = mac.Write(headerPrefix)
	var out [8]byte
	copy(out[:], mac.Sum(nil)[:8])
	return out
}

// HealthResponse is returned by GET /v1/health.
type HealthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	UDPPort int    `json:"udp_port"`
}
