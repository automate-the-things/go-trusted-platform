package disklessroot

// BootModelShell is the POSIX shell form of BootModelFromCmdline's branch
// decision, for the boot scripts that run before or beside any Go: it answers
// "diskless" only for platform_boot_model=diskless and "disk" for anything
// else — another model, no selector, no command line — so a disk node never
// takes a diskless branch. It only picks the branch; platform-initrd and
// platformd re-read and fully validate the parameters (an unknown model, a
// repeated key).
const BootModelShell = `# Print "diskless" when the command line in the named file selects the
# diskless root, "disk" otherwise.
# Usage: platformd_boot_model <cmdline file>
platformd_boot_model() {
    if [ ! -f "$1" ]; then
        echo disk
        return 0
    fi
    _cmdline=" $(tr '\n\t' '  ' < "$1") "
    case "$_cmdline" in
        *" ` + ParamBootModel + `=` + BootModel + ` "*) echo diskless ;;
        *) echo disk ;;
    esac
}
`

// ConfidentialBootShell is the POSIX shell form of the question
// ConfidentialParamsFromCmdline answers with ok. It takes every file that may
// hold the command line and succeeds when one of them names the confidential
// boot model, also beside another model, so the scripts bring up no network
// and unlock no disk on such a line; platform-initrd validates the rest.
const ConfidentialBootShell = `# Succeed when a named file selects the confidential boot model.
# Usage: platformd_boots_confidential <cmdline file>...
platformd_boots_confidential() {
    for _bc_file in "$@"; do
        [ -f "$_bc_file" ] || continue
        case " $(tr '\n\t' '  ' < "$_bc_file") " in
            *" ` + ParamBootModel + `=` + BootModelConfidential + ` "*) return 0 ;;
        esac
    done
    return 1
}
`

// BootImageShell is the POSIX shell form of the ParamBootImage reading, for
// the initrd hook that decides whether a local partition is mounted at all. It
// takes every file that may hold the command line and answers "network" when
// one of them carries the word, "installed" when none carries the parameter,
// and "unknown" for any other value or a repeated parameter, which the hook
// treats as a failed boot, as BootParams does.
const BootImageShell = `# Print "network" for an image the boot server served, "installed" for one on
# the node's own disk, "unknown" for a value that is neither.
# Usage: platformd_boot_image <cmdline file>...
platformd_boot_image() {
    _boot_image=installed
    for _bi_file in "$@"; do
        [ -f "$_bi_file" ] || continue
        _bi_line=" $(tr '\n\t' '  ' < "$_bi_file") "
        case "$_bi_line" in
            *" ` + ParamBootImage + `=` + BootImageNetwork + ` "*)
                _boot_image=` + BootImageNetwork + `
                _bi_line="${_bi_line%%" ` + ParamBootImage + `=` + BootImageNetwork + ` "*} ${_bi_line#*" ` + ParamBootImage + `=` + BootImageNetwork + `"}"
                ;;
        esac
        # What is left after the one accepted word must not name it again.
        case "$_bi_line" in
            *" ` + ParamBootImage + `="* | *" ` + ParamBootImage + ` "*)
                echo unknown
                return 0
                ;;
        esac
    done
    echo "$_boot_image"
}
`
