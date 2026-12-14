package vminit

// sysFinitModule is finit_module(2) on AMD64, missing from package syscall.
const sysFinitModule = 313

const workerAuditArch = 0xc000003e

var workerForkCalls = []uint32{57, 58} // fork, vfork
