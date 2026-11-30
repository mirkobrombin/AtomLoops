package sixtpm

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
)

const (
	Secret = "SIX-MEASURED-BOOT-v1"

	tagNoSessions = 0x8001
	tagSessions   = 0x8002

	ccEvictControl  = 0x00000120
	ccCreatePrimary = 0x00000131
	ccCreate        = 0x00000153
	ccLoad          = 0x00000157
	ccFlushContext  = 0x00000165
	ccReadPublic    = 0x00000173
	ccPolicyPCR     = 0x0000017F

	rhOwner    = 0x40000001
	rsPassword = 0x40000009

	algSHA256    = 0x000B
	algKeyedHash = 0x0008
	algNull      = 0x0010
	algECC       = 0x0023
	algAES       = 0x0006
	algCFB       = 0x0043
	curveP256    = 0x0003

	rcHandle = 0x0000008B
)

var (
	Device       = "/dev/tpmrm0"
	PCRDirectory = "/sys/class/tpm/tpm0/pcr-sha256"

	ErrForeignObject = errors.New("the SIX launch handle holds an object this system did not create")
	ErrOccupied      = errors.New("the SIX launch handle already holds an authorization")
)

type Policy struct {
	PCR7  [32]byte
	PCR8  [32]byte
	PCR9  [32]byte
	PCR10 [32]byte
	PCR11 [32]byte
}

type rcError uint32

func (e rcError) Error() string { return fmt.Sprintf("TPM returned 0x%x", uint32(e)) }

func Extend(pcr, digest [32]byte) [32]byte {
	return sha256.Sum256(append(pcr[:], digest[:]...))
}

func PCR8(kernelcache [32]byte, events [][32]byte) [32]byte {
	var pcr [32]byte
	pcr = Extend(pcr, kernelcache)
	for _, e := range events {
		pcr = Extend(pcr, e)
	}
	return pcr
}

func ReadPCR(index int) ([32]byte, error) {
	var out [32]byte
	data, err := os.ReadFile(fmt.Sprintf("%s/%d", PCRDirectory, index))
	if err != nil {
		return out, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(raw) != len(out) {
		return out, fmt.Errorf("PCR %d is not a SHA-256 value", index)
	}
	copy(out[:], raw)
	return out, nil
}

func selection() []byte {
	return []byte{0, 0, 0, 1, 0, algSHA256, 3, 0x80, 0x0F, 0x00}
}

func (p Policy) Digest() [32]byte {
	values := sha256.New()
	for _, v := range [][32]byte{p.PCR7, p.PCR8, p.PCR9, p.PCR10, p.PCR11} {
		values.Write(v[:])
	}
	h := sha256.New()
	h.Write(make([]byte, 32))
	binary.Write(h, binary.BigEndian, uint32(ccPolicyPCR))
	h.Write(selection())
	h.Write(values.Sum(nil))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type buffer struct{ bytes.Buffer }

func (b *buffer) u8(v uint8)   { b.WriteByte(v) }
func (b *buffer) u16(v uint16) { binary.Write(b, binary.BigEndian, v) }
func (b *buffer) u32(v uint32) { binary.Write(b, binary.BigEndian, v) }
func (b *buffer) sized(v []byte) {
	b.u16(uint16(len(v)))
	b.Write(v)
}

func passwordAuth() []byte {
	var a buffer
	a.u32(rsPassword)
	a.u16(0)
	a.u8(0)
	a.u16(0)
	var out buffer
	out.u32(uint32(a.Len()))
	out.Write(a.Bytes())
	return out.Bytes()
}

type TPM struct {
	rw io.ReadWriteCloser
}

func Open() (*TPM, error) {
	info, err := os.Stat(Device)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSocket != 0 {
		conn, err := net.Dial("unix", Device)
		if err != nil {
			return nil, err
		}
		return &TPM{rw: conn}, nil
	}
	fd, err := syscall.Open(Device, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: Device, Err: err}
	}
	return &TPM{rw: os.NewFile(uintptr(fd), Device)}, nil
}

func (t *TPM) Close() error { return t.rw.Close() }

func (t *TPM) transmit(cmd []byte) ([]byte, error) {
	if _, err := t.rw.Write(cmd); err != nil {
		return nil, err
	}
	resp := make([]byte, 4096)
	n := 0
	for n < 10 {
		m, err := t.rw.Read(resp[n:])
		if err != nil {
			return nil, err
		}
		if m == 0 {
			return nil, errors.New("short TPM response")
		}
		n += m
	}
	size := int(binary.BigEndian.Uint32(resp[2:6]))
	if size < 10 || size > len(resp) {
		return nil, fmt.Errorf("TPM response of %d bytes", size)
	}
	for n < size {
		m, err := t.rw.Read(resp[n:size])
		if err != nil {
			return nil, err
		}
		if m == 0 {
			return nil, errors.New("truncated TPM response")
		}
		n += m
	}
	if rc := binary.BigEndian.Uint32(resp[6:10]); rc != 0 {
		return nil, rcError(rc)
	}
	return resp[10:size], nil
}

func (t *TPM) command(tag uint16, code uint32, handles []uint32, auth bool, params []byte) ([]byte, error) {
	var body buffer
	for _, h := range handles {
		body.u32(h)
	}
	if auth {
		body.Write(passwordAuth())
	}
	body.Write(params)
	var cmd buffer
	cmd.u16(tag)
	cmd.u32(uint32(10 + body.Len()))
	cmd.u32(code)
	cmd.Write(body.Bytes())
	return t.transmit(cmd.Bytes())
}

func take(data []byte) ([]byte, []byte, error) {
	if len(data) < 2 {
		return nil, nil, errors.New("truncated TPM structure")
	}
	n := int(binary.BigEndian.Uint16(data))
	if len(data) < 2+n {
		return nil, nil, errors.New("truncated TPM structure")
	}
	return data[2 : 2+n], data[2+n:], nil
}

func (t *TPM) createPrimary() (uint32, error) {
	var pub buffer
	pub.u16(algECC)
	pub.u16(algSHA256)
	pub.u32(0x00030472)
	pub.u16(0)
	pub.u16(algAES)
	pub.u16(128)
	pub.u16(algCFB)
	pub.u16(algNull)
	pub.u16(curveP256)
	pub.u16(algNull)
	pub.u16(0)
	pub.u16(0)
	var p buffer
	p.sized([]byte{0, 0, 0, 0})
	p.sized(pub.Bytes())
	p.u16(0)
	p.u32(0)
	resp, err := t.command(tagSessions, ccCreatePrimary, []uint32{rhOwner}, true, p.Bytes())
	if err != nil {
		return 0, err
	}
	if len(resp) < 4 {
		return 0, errors.New("short CreatePrimary response")
	}
	return binary.BigEndian.Uint32(resp), nil
}

func (t *TPM) create(parent uint32, policy [32]byte) (private, public []byte, err error) {
	var sensitive buffer
	sensitive.u16(0)
	sensitive.sized([]byte(Secret))
	var pub buffer
	pub.u16(algKeyedHash)
	pub.u16(algSHA256)
	pub.u32(0x00000412)
	pub.sized(policy[:])
	pub.u16(algNull)
	pub.u16(0)
	var p buffer
	p.sized(sensitive.Bytes())
	p.sized(pub.Bytes())
	p.u16(0)
	p.u32(0)
	resp, err := t.command(tagSessions, ccCreate, []uint32{parent}, true, p.Bytes())
	if err != nil {
		return nil, nil, err
	}
	if len(resp) < 4 {
		return nil, nil, errors.New("short Create response")
	}
	private, rest, err := take(resp[4:])
	if err != nil {
		return nil, nil, err
	}
	public, _, err = take(rest)
	return private, public, err
}

func (t *TPM) load(parent uint32, private, public []byte) (uint32, []byte, error) {
	var p buffer
	p.sized(private)
	p.sized(public)
	resp, err := t.command(tagSessions, ccLoad, []uint32{parent}, true, p.Bytes())
	if err != nil {
		return 0, nil, err
	}
	if len(resp) < 8 {
		return 0, nil, errors.New("short Load response")
	}
	name, _, err := take(resp[8:])
	return binary.BigEndian.Uint32(resp), name, err
}

func (t *TPM) flush(handle uint32) {
	var p buffer
	p.u32(handle)
	t.command(tagNoSessions, ccFlushContext, nil, false, p.Bytes())
}

func (t *TPM) evict(object, persistent uint32) error {
	var p buffer
	p.u32(persistent)
	_, err := t.command(tagSessions, ccEvictControl, []uint32{rhOwner, object}, true, p.Bytes())
	return err
}

func (t *TPM) Name(handle uint32) ([]byte, bool, error) {
	resp, err := t.command(tagNoSessions, ccReadPublic, []uint32{handle}, false, nil)
	var rc rcError
	if errors.As(err, &rc) && uint32(rc)&0xFF == rcHandle {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	_, rest, err := take(resp)
	if err != nil {
		return nil, false, err
	}
	name, _, err := take(rest)
	return name, true, err
}

type Object struct {
	tpm    *TPM
	parent uint32
	handle uint32
	Name   []byte
}

func (t *TPM) Prepare(policy Policy) (*Object, error) {
	parent, err := t.createPrimary()
	if err != nil {
		return nil, fmt.Errorf("create the sealing parent: %w", err)
	}
	private, public, err := t.create(parent, policy.Digest())
	if err != nil {
		t.flush(parent)
		return nil, fmt.Errorf("seal the launch secret: %w", err)
	}
	handle, name, err := t.load(parent, private, public)
	if err != nil {
		t.flush(parent)
		return nil, fmt.Errorf("load the sealed object: %w", err)
	}
	return &Object{tpm: t, parent: parent, handle: handle, Name: name}, nil
}

func (o *Object) Release() {
	o.tpm.flush(o.handle)
	o.tpm.flush(o.parent)
}

func (o *Object) Persist(persistent uint32) error {
	_, present, err := o.tpm.Name(persistent)
	if err != nil {
		return err
	}
	if present {
		return ErrOccupied
	}
	return o.tpm.evict(o.handle, persistent)
}

func (t *TPM) Remove(persistent uint32, name []byte) error {
	current, present, err := t.Name(persistent)
	if err != nil || !present {
		return err
	}
	if len(name) == 0 || !bytes.Equal(current, name) {
		return ErrForeignObject
	}
	return t.evict(persistent, persistent)
}

func (o *Object) ObjectName() []byte { return o.Name }
