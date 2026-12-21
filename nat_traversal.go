package nex

import "context"

// NAT traversal method IDs defined by the common NEX protocol.
const (
	NATMethodRequestProbeInitiation uint32 = iota + 1
	NATMethodInitiateProbe
	NATMethodRequestProbeInitiationExt
	NATMethodReportTraversalResult
	NATMethodReportProperties
	NATMethodGetRelaySignatureKey
	NATMethodReportTraversalResultDetail
)

// RelaySignatureKey is the response to GetRelaySignatureKey.
type RelaySignatureKey struct {
	RelayMode        int32
	CurrentTime      DateTime
	Address          string
	Port             uint16
	RelayAddressType int32
	GameServerID     uint32
}

// NATTraversalClient exposes the common protocol's typed methods.
type NATTraversalClient struct{ ProtocolClient }

// NewNATTraversalClient creates a NAT traversal client over an RMC transport.
func NewNATTraversalClient(invoker RMCInvoker) *NATTraversalClient {
	return &NATTraversalClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolNATTraversal}}
}

// RequestProbeInitiation asks the server to initiate probes to target stations.
func (client *NATTraversalClient) RequestProbeInitiation(ctx context.Context, targets []StationURL) error {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		return writeStationURLList(writer, targets)
	})
	if err != nil {
		return err
	}
	_, err = client.Call(ctx, NATMethodRequestProbeInitiation, parameters)
	return err
}

// InitiateProbe asks the server to initiate a probe to one station.
func (client *NATTraversalClient) InitiateProbe(ctx context.Context, target StationURL) error {
	parameters, err := encodeMethodParameters(target.MarshalNEX)
	if err != nil {
		return err
	}
	_, err = client.Call(ctx, NATMethodInitiateProbe, parameters)
	return err
}

// RequestProbeInitiationExt requests probe initiation with the local station.
func (client *NATTraversalClient) RequestProbeInitiationExt(ctx context.Context, targets []StationURL, local StationURL) error {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		if err := writeStationURLList(writer, targets); err != nil {
			return err
		}
		return local.MarshalNEX(writer)
	})
	if err != nil {
		return err
	}
	_, err = client.Call(ctx, NATMethodRequestProbeInitiationExt, parameters)
	return err
}

// ReportTraversalResult reports whether NAT traversal succeeded and its RTT.
func (client *NATTraversalClient) ReportTraversalResult(ctx context.Context, connectionID uint32, succeeded bool, roundTripMillis uint32) error {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		writer.Uint32(connectionID)
		writer.Bool(succeeded)
		writer.Uint32(roundTripMillis)
		return writer.Err()
	})
	if err != nil {
		return err
	}
	_, err = client.Call(ctx, NATMethodReportTraversalResult, parameters)
	return err
}

// ReportProperties reports the client's observed NAT mapping, filtering and RTT.
func (client *NATTraversalClient) ReportProperties(ctx context.Context, mapping, filtering, roundTripMillis uint32) error {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		writer.Uint32(mapping)
		writer.Uint32(filtering)
		writer.Uint32(roundTripMillis)
		return writer.Err()
	})
	if err != nil {
		return err
	}
	_, err = client.Call(ctx, NATMethodReportProperties, parameters)
	return err
}

// GetRelaySignatureKey requests the current relay endpoint and key parameters.
func (client *NATTraversalClient) GetRelaySignatureKey(ctx context.Context) (RelaySignatureKey, error) {
	data, err := client.Call(ctx, NATMethodGetRelaySignatureKey, nil)
	if err != nil {
		return RelaySignatureKey{}, err
	}
	var key RelaySignatureKey
	err = decodeMethodResponse(data, func(reader *Reader) error {
		key.RelayMode = reader.Int32()
		key.CurrentTime = DateTime(reader.Uint64())
		key.Address = reader.String()
		key.Port = reader.Uint16()
		key.RelayAddressType = reader.Int32()
		key.GameServerID = reader.Uint32()
		return reader.Err()
	})
	return key, err
}

// ReportTraversalResultDetail reports the traversal result and platform detail.
func (client *NATTraversalClient) ReportTraversalResultDetail(ctx context.Context, connectionID uint32, succeeded bool, detail int32, roundTripMillis uint32) error {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		writer.Uint32(connectionID)
		writer.Bool(succeeded)
		writer.Int32(detail)
		writer.Uint32(roundTripMillis)
		return writer.Err()
	})
	if err != nil {
		return err
	}
	_, err = client.Call(ctx, NATMethodReportTraversalResultDetail, parameters)
	return err
}

func writeStationURLList(writer *Writer, values []StationURL) error {
	return WriteList(writer, values, func(writer *Writer, station StationURL) error {
		return station.MarshalNEX(writer)
	})
}

func readStationURLList(reader *Reader) ([]StationURL, error) {
	return ReadList(reader, func(reader *Reader) (StationURL, error) {
		var station StationURL
		err := station.UnmarshalNEX(reader)
		return station, err
	})
}
