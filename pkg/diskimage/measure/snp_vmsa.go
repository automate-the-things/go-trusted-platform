package measure

import "encoding/binary"

// snpBootProcessorEntry is where the first processor starts: the x86 reset
// vector.
const snpBootProcessorEntry = 0xfffffff0

// Processor signatures (CPUID function 1, EAX) of the EPYC generations.
const (
	snpSignatureNaples = 0x00800f12 // family 17h, model 01h, stepping 2
	snpSignatureRome   = 0x00830f10 // family 17h, model 31h, stepping 0
	snpSignatureMilan  = 0x00a00f11 // family 19h, model 01h, stepping 1
	snpSignatureGenoa  = 0x00a10f10 // family 19h, model 11h, stepping 0
)

// snpProcessorSignatures is the processor signature of each of QEMU's CPU
// models the prediction knows. A model is listed with a vector of the
// independent calculator in testdata/snp.
var snpProcessorSignatures = map[string]uint32{
	"EPYC":          snpSignatureNaples,
	"EPYC-IBPB":     snpSignatureNaples,
	"EPYC-v1":       snpSignatureNaples,
	"EPYC-v2":       snpSignatureNaples,
	"EPYC-v3":       snpSignatureNaples,
	"EPYC-v4":       snpSignatureNaples,
	"EPYC-Rome":     snpSignatureRome,
	"EPYC-Rome-v1":  snpSignatureRome,
	"EPYC-Rome-v2":  snpSignatureRome,
	"EPYC-Rome-v3":  snpSignatureRome,
	"EPYC-Milan":    snpSignatureMilan,
	"EPYC-Milan-v1": snpSignatureMilan,
	"EPYC-Milan-v2": snpSignatureMilan,
	"EPYC-Genoa":    snpSignatureGenoa,
	"EPYC-Genoa-v1": snpSignatureGenoa,
}

// snpVMSA is the page with the state (VMSA) a virtual processor starts in at
// entry: the x86 reset state as QEMU and KVM set it. The offsets are those of
// the save area in the AMD64 Architecture Programmer's Manual, volume 2,
// appendix B. A field not named here is zero.
func snpVMSA(entry, signature uint32, features uint64) []byte {
	le := binary.LittleEndian
	page := make([]byte, snpPageSize)

	segment := func(at int, selector, attributes uint16, base uint64) {
		le.PutUint16(page[at:], selector)
		le.PutUint16(page[at+2:], attributes)
		le.PutUint32(page[at+4:], 0xffff) // the limit
		le.PutUint64(page[at+8:], base)
	}
	const dataSegment = 0x93
	segment(0x00, 0, dataSegment, 0)                      // ES
	segment(0x10, 0xf000, 0x9b, uint64(entry&0xffff0000)) // CS
	segment(0x20, 0, dataSegment, 0)                      // SS
	segment(0x30, 0, dataSegment, 0)                      // DS
	segment(0x40, 0, dataSegment, 0)                      // FS
	segment(0x50, 0, dataSegment, 0)                      // GS
	segment(0x60, 0, 0, 0)                                // GDTR
	segment(0x70, 0, 0x82, 0)                             // LDTR
	segment(0x80, 0, 0, 0)                                // IDTR
	segment(0x90, 0, 0x8b, 0)                             // TR
	le.PutUint64(page[0x0d0:], 0x1000)                    // EFER: SVME
	le.PutUint64(page[0x148:], 0x40)                      // CR4: MCE
	le.PutUint64(page[0x158:], 0x10)                      // CR0: ET
	le.PutUint64(page[0x160:], 0x400)                     // DR7
	le.PutUint64(page[0x168:], 0xffff0ff0)                // DR6
	le.PutUint64(page[0x170:], 0x2)                       // RFLAGS
	le.PutUint64(page[0x178:], uint64(entry&0xffff))      // RIP
	le.PutUint64(page[0x268:], 0x0007040600070406)        // G_PAT
	le.PutUint64(page[0x310:], uint64(signature))         // RDX
	le.PutUint64(page[0x3b0:], features)                  // SEV_FEATURES
	le.PutUint64(page[0x3e8:], 0x1)                       // XCR0
	le.PutUint32(page[0x408:], 0x1f80)                    // MXCSR
	le.PutUint16(page[0x410:], 0x37f)                     // the x87 control word
	return page
}
