package nex

import "context"

// Method IDs for the Secure Connection protocol (11).
const (
	SecureMethodRegister uint32 = iota + 1
	SecureMethodRequestConnectionData
	SecureMethodRequestURLs
	SecureMethodRegisterEx
	SecureMethodTestConnectivity
	SecureMethodUpdateURLs
	SecureMethodReplaceURL
	SecureMethodSendReport
)

// ConnectionData associates a peer StationURL with its rendezvous connection ID.
type ConnectionData struct {
	StationURL   StationURL
	ConnectionID uint32
}

// SecureConnectionClient exposes raw and common typed secure-connection calls.
type SecureConnectionClient struct{ ProtocolClient }

func NewSecureConnectionClient(invoker RMCInvoker) *SecureConnectionClient {
	return &SecureConnectionClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolSecureConnection}}
}

// Register publishes the caller's local station URLs and returns the server's
// connection ID and public URL.
func (client *SecureConnectionClient) Register(ctx context.Context, urls []StationURL) (uint32, StationURL, error) {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		return writeStationURLList(writer, urls)
	})
	if err != nil {
		return 0, StationURL{}, err
	}
	data, err := client.Call(ctx, SecureMethodRegister, parameters)
	if err != nil {
		return 0, StationURL{}, err
	}
	var connectionID uint32
	var publicURL StationURL
	err = decodeMethodResponse(data, func(reader *Reader) error {
		result := reader.Result()
		if result.IsError() {
			return result
		}
		connectionID = reader.Uint32()
		if err := publicURL.UnmarshalNEX(reader); err != nil {
			return err
		}
		return reader.Err()
	})
	return connectionID, publicURL, err
}

// TestConnectivity sends the protocol's zero-parameter connectivity check.
func (client *SecureConnectionClient) TestConnectivity(ctx context.Context) error {
	_, err := client.Call(ctx, SecureMethodTestConnectivity, nil)
	return err
}

// UpdateURLs replaces the caller's registered station URL list.
func (client *SecureConnectionClient) UpdateURLs(ctx context.Context, urls []StationURL) error {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		return writeStationURLList(writer, urls)
	})
	if err != nil {
		return err
	}
	_, err = client.Call(ctx, SecureMethodUpdateURLs, parameters)
	return err
}

// SendReport forwards an opaque monitoring report to the secure server.
func (client *SecureConnectionClient) SendReport(ctx context.Context, reportID uint32, report []byte) error {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		writer.Uint32(reportID)
		writer.QBuffer(report)
		return writer.Err()
	})
	if err != nil {
		return err
	}
	_, err = client.Call(ctx, SecureMethodSendReport, parameters)
	return err
}

// ReplaceURL updates one of the caller's advertised stations.
func (client *SecureConnectionClient) ReplaceURL(ctx context.Context, previous, replacement StationURL) error {
	params, err := encodeMethodParameters(func(w *Writer) error {
		if err := previous.MarshalNEX(w); err != nil {
			return err
		}
		return replacement.MarshalNEX(w)
	})
	if err != nil {
		return err
	}
	_, err = client.Call(ctx, SecureMethodReplaceURL, params)
	return err
}
