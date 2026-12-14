package environments

import "context"

// Allotment is the memory, in MiB, and the processors given to the VM of an
// environment (ARCHITECTURE.md 11.1): sent with each start, osixia-atoll-agent
// bounds them and writes them in its definition.
type Allotment struct {
	MemoryMiB int `json:"memoryMiB"`
	CPUs      int `json:"cpus"`
}

// MinMemoryMiB is the least memory a VM gets.
const MinMemoryMiB = 1024

// Limits are what this computer can give a VM: its memory but what the
// host itself needs, and its processors.
func Limits() Allotment {
	l := machineLimits()
	return Allotment{MemoryMiB: max(l.memoryMiB, MinMemoryMiB), CPUs: l.cpus}
}

// Fit bounds r to what the computer can give, a value 0 left as is.
func (r Allotment) Fit() Allotment {
	l := Limits()
	if r.MemoryMiB != 0 {
		r.MemoryMiB = min(max(r.MemoryMiB, MinMemoryMiB), l.MemoryMiB)
	}
	if r.CPUs != 0 {
		r.CPUs = min(max(r.CPUs, 1), l.CPUs)
	}
	return r
}

// DefinedAllotment returns the resources the definition of the VM of id
// gives, as it would start now.
func (l *Libvirt) DefinedAllotment(ctx context.Context, id string) (Allotment, error) {
	r, err := l.managedResources(ctx, id)
	if err != nil {
		return Allotment{}, err
	}
	return Allotment{MemoryMiB: int(r.MemoryMib), CPUs: int(r.Cpus)}, nil
}
