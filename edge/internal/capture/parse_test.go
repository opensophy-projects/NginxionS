package capture

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"
)

func ethFrame(etherType uint16, payload []byte, vlan bool) []byte {
	var hdr []byte
	if vlan {
		hdr = make([]byte, 18)
		binary.BigEndian.PutUint16(hdr[12:14], ethP8021Q)
		binary.BigEndian.PutUint16(hdr[16:18], etherType)
	} else {
		hdr = make([]byte, 14)
		binary.BigEndian.PutUint16(hdr[12:14], etherType)
	}
	return append(hdr, payload...)
}

func ipv4Packet(src, dst string, proto byte, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[9] = proto
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	copy(pkt[20:], payload)
	return pkt
}

func ipv6Packet(src, dst string, nextHeader byte, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60
	pkt[6] = nextHeader
	copy(pkt[8:24], net.ParseIP(src).To16())
	copy(pkt[24:40], net.ParseIP(dst).To16())
	copy(pkt[40:], payload)
	return pkt
}

func tcpSegment(dstPort int, flags byte) []byte {
	seg := make([]byte, 20)
	binary.BigEndian.PutUint16(seg[2:4], uint16(dstPort))
	seg[12] = 5 << 4
	seg[13] = flags
	return seg
}

func udpDatagram(dstPort int) []byte {
	seg := make([]byte, 8)
	binary.BigEndian.PutUint16(seg[2:4], uint16(dstPort))
	return seg
}

func TestParseFrameTCPAndUDP(t *testing.T) {
	frame := ethFrame(ethPIP, ipv4Packet("203.0.113.9", "198.51.100.1", protoTCP, tcpSegment(443, 0x02)), false)
	ev, ok := ParseFrame(frame)
	if !ok || ev.SrcIP != "203.0.113.9" || ev.DstPort != 443 || ev.Protocol != "tcp" || !ev.SYN || !ev.NewConnection {
		t.Fatalf("SYN: %+v %v", ev, ok)
	}
	// SYN+ACK is a server response, not a new inbound attempt.
	frame = ethFrame(ethPIP, ipv4Packet("198.51.100.1", "203.0.113.9", protoTCP, tcpSegment(443, 0x12)), false)
	if _, ok := ParseFrame(frame); ok {
		t.Fatal("SYN+ACK must be ignored")
	}
	// ACK / data segments are ignored as well.
	frame = ethFrame(ethPIP, ipv4Packet("203.0.113.9", "198.51.100.1", protoTCP, tcpSegment(443, 0x10)), false)
	if _, ok := ParseFrame(frame); ok {
		t.Fatal("ACK must be ignored")
	}
	frame = ethFrame(ethPIP, ipv4Packet("203.0.113.9", "198.51.100.1", protoUDP, udpDatagram(53)), false)
	ev, ok = ParseFrame(frame)
	if !ok || ev.SrcIP != "203.0.113.9" || ev.DstPort != 53 || ev.Protocol != "udp" || ev.SYN {
		t.Fatalf("UDP: %+v %v", ev, ok)
	}
}

func TestParseFrameIPv6AndVLAN(t *testing.T) {
	frame := ethFrame(ethPIPv6, ipv6Packet("2001:db8::9", "2001:db8::1", protoTCP, tcpSegment(8443, 0x02)), false)
	ev, ok := ParseFrame(frame)
	if !ok || ev.SrcIP != "2001:db8::9" || ev.DstPort != 8443 || ev.Protocol != "tcp" {
		t.Fatalf("IPv6 TCP: %+v %v", ev, ok)
	}
	frame = ethFrame(ethPIPv6, ipv6Packet("2001:db8::9", "2001:db8::1", protoUDP, udpDatagram(5353)), true)
	ev, ok = ParseFrame(frame)
	if !ok || ev.SrcIP != "2001:db8::9" || ev.DstPort != 5353 || ev.Protocol != "udp" {
		t.Fatalf("VLAN IPv6 UDP: %+v %v", ev, ok)
	}
	frame = ethFrame(ethPIP, ipv4Packet("192.0.2.10", "192.0.2.20", protoTCP, tcpSegment(22, 0x02)), true)
	ev, ok = ParseFrame(frame)
	if !ok || ev.DstPort != 22 || ev.SrcIP != "192.0.2.10" {
		t.Fatalf("VLAN IPv4 TCP: %+v %v", ev, ok)
	}
}

func TestParseFrameRejectsShortAndOther(t *testing.T) {
	if _, ok := ParseFrame([]byte{1, 2, 3}); ok {
		t.Fatal("short frame must be ignored")
	}
	arp := make([]byte, 42)
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	if _, ok := ParseFrame(arp); ok {
		t.Fatal("ARP must be ignored")
	}
	// IPv4 header with IHL larger than the frame.
	bad := ethFrame(ethPIP, []byte{0x4f, 0, 0, 20}, false)
	if _, ok := ParseFrame(bad); ok {
		t.Fatal("truncated IPv4 must be ignored")
	}
}

func TestSynUDPFilterCompiles(t *testing.T) {
	filters, err := synUDPFilter()
	if err != nil {
		t.Fatal(err)
	}
	if len(filters) == 0 || len(filters) > 4096 {
		t.Fatalf("unexpected filter length %d", len(filters))
	}
	// Every jump must land within the program.
	for i, ins := range filters {
		if ins.Code&0x07 != syscall.BPF_JMP {
			continue
		}
		next := i + 1
		if next+int(ins.Jt) >= len(filters) || next+int(ins.Jf) >= len(filters) {
			t.Fatalf("instruction %d jumps out of program: jt=%d jf=%d len=%d", i, ins.Jt, ins.Jf, len(filters))
		}
	}
}
