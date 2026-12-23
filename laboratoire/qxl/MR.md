# Draft: Request write combining for QXL VRAM uploads

Large bitmap uploads can exceed a 24 fps frame budget on an AMD KVM host. This patch requests MmWriteCombined for QXL_VRAM_RANGE_INDEX only. It leaves the RAM and ROM cache policies unchanged and retries with MmNonCached if the mapping fails. If a memory range still cannot be mapped, stop initialization so the next range cannot be mistaken for the missing one.

Order writes before publishing command, cursor and worker queue entries with KeMemoryBarrier. Review is particularly welcome on cross-thread publication, allocator metadata in VRAM, and whether all supported configurations allow WC on the 32-bit aperture.

## Tests on AMD

Built all three variants from 459536ecb9b2df9656277b9bbd8b155b04b6ed01 with the same EWDK, Win10Release x64 settings, test signing and version 10.0.0.21002. The control keeps the error handling and barriers, with tryWC forced to FALSE. Each Windows 11 guest used a separate overlay of the same offline disk, 4 vCPUs, 8 GiB, two QXL adapters, one 1920 × 1080 display and no SPICE viewer. Checked both adapter versions and compared the installed driver hash against each build.

Three consecutive runs of 360 GDI draws at 24 Hz, 1857 × 1045. Paired ETW events 257 and 298 by thread and dimensions.

| Variant | Matched pairs | Mean preparation time per run (ms) | Preparation starts/s |
| --- | --- | --- | --- |
| Upstream | 198 / 190 / 187 | 62.701 / 66.961 / 67.794 | 13.19 / 12.68 / 12.47 |
| Control | 191 / 198 / 192 | 65.735 / 63.790 / 65.777 | 12.74 / 13.23 / 12.86 |
| Candidate | 229 / 360 / 360 | 3.096 / 3.572 / 3.517 | 15.25 / 24.02 / 24.03 |

One QEMU capture per variant matched all 1,940,565 pixels of a generated pattern. The lower match count in the first candidate run remains unexplained.

VLC 3.0.24 playing 1080p24 H.264 fullscreen yielded 13.91, 14.48 and 23.76 preparation starts/s respectively for updates at least 1880 × 1040. The first upstream and control samples had no matching pairs and were retried. Playback positions were not synchronized. These rates describe driver work, not frames delivered to a viewer.

## Review status

Test order was candidate, control, upstream. The candidate was tested after reboot following an interrupted host process, the others immediately after driver installation. The effective memory type remains unverified. Intel testing, forced fallback, repeated boots, cursor and multi-display testing remain open. An earlier 0.21 prototype had one boot stall and pointer and display issues of unknown cause. No installer or signing changes are included.
