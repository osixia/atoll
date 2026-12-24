package agentipc

// People holds a directory by session account, named by its UID
// (ARCHITECTURE.md 2.1): made by osixia-atoll-agent, reserved to that account
// and so to its person, the same in every installation mode, outside the
// directories of the Linux account and of libvirt. The interface keeps there
// only what serves before a space opens.
const People = "/var/lib/osixia-atoll/people"

// Images keeps the images of the islets common to the people of the
// computer, under the print of each disk, side by side, a layer naming the
// one it is over (isletfile.LayerParent): written by osixia-atoll-agent
// alone, read only for all.
const Images = "/var/lib/osixia-atoll/images"

// Spaces holds where the vault of each person opens, named by the person
// (Response.person): their image LUKS2 mounts there (ARCHITECTURE.md 6.0.1);
// closed, the directory is root's, empty, and nothing of the person is kept.
const Spaces = "/var/lib/osixia-atoll/spaces"

// IsletStorage is the root-controlled view of an active islet directory.
const IsletStorage = "/run/osixia-atoll/islet-storage"

// IsletReferences is where the personal references of the open person are
// published read-only for the QEMU of their islets, one directory per
// person, reachable by the IsletsGroup only (ARCHITECTURE.md 2.1).
const IsletReferences = "/run/osixia-atoll/islet-references"

// IsletsGroup has every islet account (osixia-atoll-qemu-N, N its index) as member.
const IsletsGroup = "osixia-atoll-islets"

// SystemVMsGroup has every account of a system VM as member, never an islet:
// on our ISO, it crosses the directory of libvirt toward the one of its own
// domain, and gives nothing else (ARCHITECTURE.md 11.6).
const SystemVMsGroup = "osixia-atoll-vms"
