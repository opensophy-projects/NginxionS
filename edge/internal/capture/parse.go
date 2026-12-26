// Package capture feeds real interface traffic into the edge L4 detector.
//
// It opens an AF_PACKET socket per interface with a classic BPF filter that only admits UDP datagrams and TCP SYNs
// (without ACK), optionally behind a single 802.1Q/802.1ad VLAN tag. That keeps the per-packet cost low while
// covering every interface/zone (WAN, DMZ, LAN), not only host input or nginx.
package capture

import (
	"encoding/binary"
	"net"

	"nginxions/edge/internal/detect"
)

const (
	ethPAll    = 0x0003
	ethPIP     = 0x0800
	ethPIPv6   = 0x86dd
	ethP8021Q  = 0x8100
	ethP8021AD = 0x88a8
	protoTCP   = 6
	protoUDP   = 17
)

// ParseFrame extracts a metadata-only flow event from an Ethernet frame. Frames that are not TCP SYN (without ACK)
// or UDP are ignored so the detector sees new connection attempts and UDP port probes rather than every packet.
func ParseFrame(frame []byte) (detect.Event, bool) {
	if len(frame) < 14 {
		return detect.Event{}, false
	}
	etherType := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	if etherType == ethP8021Q || etherType == ethP8021AD {
		if len(frame) < 18 {
			return detect.Event{}, false
		}
		etherType = binary.BigEndian.Uint16(frame[16:18])
		off = 18
	}
	switch etherType {
	case ethPIP:
		if len(frame) < off+20 {
			return detect.Event{}, false
		}
		ihl := int(frame[off]&0x0f) * 4
		if ihl < 20 || len(frame) < off+ihl {
			return detect.Event{}, false
		}
		proto := frame[off+9]
		src := net.IP(frame[off+12 : off+16]).String()
		return parseL4(proto, src, frame[off+ihl:], len(frame))
	case ethPIPv6:
		// Extension headers (hop-by-hop, routing, fragment, destination options) are not parsed here; TCP/UDP
		// directly after the fixed header is the common case and anything else is simply not counted.
		if len(frame) < off+40 {
			return detect.Event{}, false
		}
		proto := frame[off+6]
		src := net.IP(frame[off+8 : off+24]).String()
		return parseL4(proto, src, frame[off+40:], len(frame))
	default:
		return detect.Event{}, false
	}
}

func parseL4(proto byte, src string, payload []byte, frameLen int) (detect.Event, bool) {
	switch proto {
	case protoTCP:
		if len(payload) < 20 {
			return detect.Event{}, false
		}
		flags := payload[13]
		if flags&0x02 == 0 || flags&0x10 != 0 {
			return detect.Event{}, false
		}
		return detect.Event{
			SrcIP:         src,
			DstPort:       int(binary.BigEndian.Uint16(payload[2:4])),
			Protocol:      "tcp",
			SYN:           true,
			NewConnection: true,
			Bytes:         int64(frameLen),
		}, true
	case protoUDP:
		if len(payload) < 8 {
			return detect.Event{}, false
		}
		return detect.Event{
			SrcIP:    src,
			DstPort:  int(binary.BigEndian.Uint16(payload[2:4])),
			Protocol: "udp",
			Bytes:    int64(frameLen),
		}, true
	default:
		return detect.Event{}, false
	}
}
