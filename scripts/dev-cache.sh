# Sourced by dev-workflow.sh. A cache hit must also verify the image bytes;
# the fingerprint alone never establishes that an image is usable.
sysvm_fingerprint() {
	local vm=$1 file
	{
		# The Debian tree the images are made of (sysvm_tree), made first.
		cat bin/.sysvm-root/packages || return
		printf '%s\n' "${SYSVM_LOG_MODULES:-1}" "${GOFLAGS:-}"
		"${OSIXIA_ATOLL_DEV_GO:-go}" version || return
		# Without the revision in development: a commit that changes nothing
		# of an image keeps it, which then tells the revision it was built at.
		bash scripts/version.sh | sed 's/-dev+.*/-dev/' || return
		sha256sum scripts/sysvm-image.sh "scripts/build-$vm.sh" scripts/version.sh || return
		for file in go.work go.work.sum contracts/go.mod contracts/go.sum agent/go.mod agent/go.sum; do
			if [[ -f $file ]]; then sha256sum "$file" || return; fi
		done
		# Include additions/removals, transitive local imports and embedded files.
		# Dependency module versions and sums above cover the external modules.
		local files
		files=$(CGO_ENABLED=0 "${OSIXIA_ATOLL_DEV_GO:-go}" list -deps -f '{{if .Module}}{{if .Module.Main}}{{$dir := .Dir}}{{range .GoFiles}}{{$dir}}/{{.}}{{"\n"}}{{end}}{{range .EmbedFiles}}{{$dir}}/{{.}}{{"\n"}}{{end}}{{end}}{{end}}' "./agent/cmd/osixia-atoll-$vm-agent") || return
		while IFS= read -r file; do
			[[ -z $file ]] || sha256sum "$file" || return
		done <<<"$files"
		# Firmware, libraries and distribution packages used by the builders.
		# Not our own packages: made from the images, with the time of their
		# build as version, each installation would have the images built again.
		dpkg-query -W -f='${binary:Package} ${Version}\n' | sed '/^osixia-atoll-/d' | LC_ALL=C sort || return
		# None on a computer without firmware, as a CI runner.
		if [[ -d /lib/firmware ]]; then
			find -L /lib/firmware -type f -printf '%p %s %T@\n' | LC_ALL=C sort || return
		fi
	} | sha256sum
}

sysvm_current() {
	local vm=$1 fingerprint=$2 file
	[[ -f bin/$vm/dev-inputs.sha256 && $(<"bin/$vm/dev-inputs.sha256") = "$fingerprint" && -s bin/$vm/sources && -f bin/$vm/release ]] || return 1
	for file in vmlinuz initramfs.cpio VERSIONS SHA256SUMS; do
		[[ -s bin/$vm/$file ]] || return 1
	done
	(cd "bin/$vm" && sha256sum -c --status SHA256SUMS) || return 1
	# Keep the installer's independent freshness check satisfied after a
	# checkout that touched files without changing their content.
	local -a sources
	mapfile -t sources <"bin/$vm/sources"
	local newer
	newer=$(find "${sources[@]}" -maxdepth 1 -name '*.go' ! -name '*_test.go' -newer "bin/$vm/initramfs.cpio" -print -quit) || return 1
	[[ -z $newer ]]
}
