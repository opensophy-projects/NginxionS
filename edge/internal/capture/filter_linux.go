//go:build linux

package capture

import (
	"fmt"
	"syscall"
)

type jumpRef struct {
	insn   int
	jt, jf string
}

type asm struct {
	ins    []syscall.SockFilter
	labels map[string]int
	jumps  []jumpRef
}

func newAsm() *asm { return &asm{labels: map[string]int{}} }

func (a *asm) label(name string) { a.labels[name] = len(a.ins) }

func (a *asm) op(code uint16, k uint32) {
	a.ins = append(a.ins, syscall.SockFilter{Code: code, K: k})
}

func (a *asm) jmp(code uint16, k uint32, jt, jf string) {
	a.jumps = append(a.jumps, jumpRef{insn: len(a.ins), jt: jt, jf: jf})
	a.ins = append(a.ins, syscall.SockFilter{Code: code, K: k})
}

func (a *asm) resolve() ([]syscall.SockFilter, error) {
	for _, j := range a.jumps {
		set := func(name string) (uint8, error) {
			target, ok := a.labels[name]
			if !ok {
				return 0, fmt.Errorf("unknown label %q", name)
			}
			off := target - j.insn - 1
			if off < 0 || off > 255 {
				return 0, fmt.Errorf("jump to %q out of range: %d", name, off)
			}
			return uint8(off), nil
		}
		jt, err := set(j.jt)
		if err != nil {
			return nil, err
		}
		jf, err := set(j.jf)
		if err != nil {
			return nil, err
		}
		a.ins[j.insn].Jt = jt
		a.ins[j.insn].Jf = jf
	}
	return a.ins, nil
}

// synUDPFilter builds the classic BPF program attached to the capture socket: accept only TCP SYN without ACK and
// UDP, for IPv4/IPv6 with or without one VLAN tag (802.1Q / 802.1ad). Everything else is dropped in the kernel.
func synUDPFilter() ([]syscall.SockFilter, error) {
	ldH := uint16(syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS)
	ldB := uint16(syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS)
	ldIndB := uint16(syscall.BPF_LD | syscall.BPF_B | syscall.BPF_IND)
	msh := uint16(syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH)
	and := uint16(syscall.BPF_ALU | syscall.BPF_AND | syscall.BPF_K)
	jeq := uint16(syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K)
	ret := uint16(syscall.BPF_RET | syscall.BPF_K)

	a := newAsm()
	a.op(ldH, 12) // ethertype
	a.jmp(jeq, ethPIP, "v4-14", "ether")
	a.label("ether")
	a.jmp(jeq, ethPIPv6, "v6-14", "vlan-check")
	a.label("vlan-check")
	a.jmp(jeq, ethP8021Q, "vlan", "vlan-check-ad")
	a.label("vlan-check-ad")
	a.jmp(jeq, ethP8021AD, "vlan", "reject")
	a.label("vlan")
	a.op(ldH, 16) // inner ethertype
	a.jmp(jeq, ethPIP, "v4-18", "vlan-v6")
	a.label("vlan-v6")
	a.jmp(jeq, ethPIPv6, "v6-18", "reject")

	emitV4 := func(base int) {
		suffix := fmt.Sprintf("-%d", base)
		a.label("v4" + suffix)
		a.op(ldB, uint32(base+9)) // IP protocol
		a.jmp(jeq, protoUDP, "accept", "v4-tcp"+suffix)
		a.label("v4-tcp" + suffix)
		a.jmp(jeq, protoTCP, "v4-syn"+suffix, "reject")
		a.label("v4-syn" + suffix)
		a.op(msh, uint32(base))
		a.op(ldIndB, uint32(base+13))
		a.op(and, 0x12)
		a.jmp(jeq, 0x02, "accept", "reject")
	}
	emitV6 := func(base int) {
		suffix := fmt.Sprintf("-%d", base)
		a.label("v6" + suffix)
		a.op(ldB, uint32(base+6)) // next header
		a.jmp(jeq, protoUDP, "accept", "v6-tcp"+suffix)
		a.label("v6-tcp" + suffix)
		a.jmp(jeq, protoTCP, "v6-syn"+suffix, "reject")
		a.label("v6-syn" + suffix)
		a.op(ldB, uint32(base+40+13)) // TCP flags after fixed IPv6 header
		a.op(and, 0x12)
		a.jmp(jeq, 0x02, "accept", "reject")
	}
	emitV4(14)
	emitV6(14)
	emitV4(18)
	emitV6(18)

	a.label("accept")
	a.op(ret, 0xffffffff)
	a.label("reject")
	a.op(ret, 0)
	return a.resolve()
}
