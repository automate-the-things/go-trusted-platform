package quic

import (
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/internal/cawire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// caVerifyRequestWire is the daemon QUIC handler's CAVerify request
// (pkg/api/quic CAVerifyRequest). check_revoked is the field older daemons
// read; it is sent alongside verify_revocation so either asks for the check.
type caVerifyRequestWire struct {
	CertificatePem   string   `codec:"certificate_pem"`
	CertificateDer   []byte   `codec:"certificate_der"`
	CheckRevoked     bool     `codec:"check_revoked"`
	VerifyRevocation bool     `codec:"verify_revocation"`
	VerifyExpiration bool     `codec:"verify_expiration"`
	TrustedRoots     [][]byte `codec:"trusted_roots"`
}

// caVerifyReplyWire is the daemon QUIC handler's CAVerify reply; the
// per-certificate chain summaries it also carries are not decoded here.
type caVerifyReplyWire struct {
	Valid        bool     `codec:"valid"`
	Status       string   `codec:"status"`
	Errors       []string `codec:"errors"`
	Warnings     []string `codec:"warnings"`
	ChainSerials []string `codec:"chain_serials"`
	Revoked      bool     `codec:"revoked"`
	Timestamp    int64    `codec:"timestamp"`
}

func init() {
	methodRequestEncoders[platformv1.CAService_VerifyCertificate_FullMethodName] = encodeVerifyCertificateRequest
	methodResponseDecoders[platformv1.CAService_VerifyCertificate_FullMethodName] = decodeVerifyCertificateReply
}

func encodeVerifyCertificateRequest(args interface{}) (interface{}, error) {
	in, ok := args.(*platformv1.VerifyCertificateRequest)
	if !ok {
		return nil, ErrInvalidArgsType{Method: platformv1.CAService_VerifyCertificate_FullMethodName}
	}
	return &caVerifyRequestWire{
		CertificatePem:   string(in.GetCertificatePem()),
		CertificateDer:   in.GetCertificateDer(),
		CheckRevoked:     in.GetVerifyRevocation(),
		VerifyRevocation: in.GetVerifyRevocation(),
		VerifyExpiration: in.GetVerifyExpiration(),
		TrustedRoots:     in.GetTrustedRoots(),
	}, nil
}

func decodeVerifyCertificateReply(payload []byte, reply interface{}) error {
	out, ok := reply.(*platformv1.VerifyCertificateResponse)
	if !ok {
		return ErrInvalidReplyType{Method: platformv1.CAService_VerifyCertificate_FullMethodName}
	}
	var wire caVerifyReplyWire
	if err := quicwire.DecodePayload(payload, &wire); err != nil {
		return ErrDecodingFailed{Err: err}
	}
	// The QUIC wire status is the certificate's status; the protobuf
	// status is the verdict's, as the gRPC service builds it.
	out.Status = &platformv1.Status{Success: wire.Valid, Message: verifyStatusMessage(wire.Valid, wire.Errors)}
	out.Valid = wire.Valid
	out.Revoked = wire.Revoked
	out.Errors = wire.Errors
	out.Warnings = wire.Warnings
	out.Chain = wire.ChainSerials
	out.Timestamp = cawire.Time(wire.Timestamp)
	return nil
}

// verifyStatusMessage is the status message the gRPC CA service returns
// for a verdict.
func verifyStatusMessage(valid bool, errors []string) string {
	if valid {
		return "certificate verification successful"
	}
	if len(errors) > 0 {
		return "certificate verification failed: " + errors[0]
	}
	return "certificate verification failed"
}
