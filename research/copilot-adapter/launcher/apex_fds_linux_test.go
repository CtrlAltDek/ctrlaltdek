//go:build linux

package launcher

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestApexDescriptorsRequireBoundControlAndNoExtraFiles(t *testing.T) {
	const cpuPath = "/sys/fs/cgroup/system.slice/ctrlaltdek-apex-test.service/cpu.max"
	valid := []apexDescriptor{
		{number: 1, target: "/dev/null", mode: unix.S_IFCHR, access: unix.O_WRONLY},
		{number: 2, target: "/dev/null", mode: unix.S_IFCHR, access: unix.O_WRONLY},
		{number: 3, target: cpuPath, mode: unix.S_IFREG, access: unix.O_RDONLY, cpuMatches: true},
		{number: 4, target: "socket:[123]", mode: unix.S_IFSOCK, stream: true, peerPID: 456, peerUID: 1001},
		{number: 5, target: "anon_inode:[eventpoll]"},
		{number: 6, target: "anon_inode:[eventfd]"},
	}
	if err := validateApexDescriptors(valid, cpuPath, 456, 1001); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func([]apexDescriptor) []apexDescriptor{
		"wrong control peer": func(v []apexDescriptor) []apexDescriptor { v[3].peerPID++; return v },
		"wrong control uid":  func(v []apexDescriptor) []apexDescriptor { v[3].peerUID++; return v },
		"unconnected socket": func(v []apexDescriptor) []apexDescriptor { v[3].stream = false; return v },
		"untrusted cpu file": func(v []apexDescriptor) []apexDescriptor { v[2].cpuMatches = false; return v },
		"writable cpu file":  func(v []apexDescriptor) []apexDescriptor { v[2].access = unix.O_RDWR; return v },
		"stdout file":        func(v []apexDescriptor) []apexDescriptor { v[0].target = "/tmp/out"; return v },
		"unexpected file": func(v []apexDescriptor) []apexDescriptor {
			return append(v, apexDescriptor{number: 7, target: "/run/secret", mode: unix.S_IFREG})
		},
		"duplicate socket": func(v []apexDescriptor) []apexDescriptor {
			second := v[3]
			second.number = 7
			return append(v, second)
		},
		"missing control": func(v []apexDescriptor) []apexDescriptor { return append(v[:3], v[4:]...) },
	} {
		t.Run(name, func(t *testing.T) {
			copy := append([]apexDescriptor(nil), valid...)
			if err := validateApexDescriptors(mutate(copy), cpuPath, 456, 1001); err == nil {
				t.Fatal("unsafe descriptors accepted")
			}
		})
	}
}
