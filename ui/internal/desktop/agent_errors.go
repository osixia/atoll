package desktop

import (
	"encoding/json"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// errorFields name, as the forms of the frontend do, the values of a form
// osixia-atoll-agent refuses (agentv1.ErrorField).
var errorFields = map[agentv1.ErrorField]string{
	agentv1.ErrorField_ERROR_FIELD_NAME:              "name",
	agentv1.ErrorField_ERROR_FIELD_ALLOWED_IPS:       "allowedIPs",
	agentv1.ErrorField_ERROR_FIELD_ENDPOINT:          "endpoint",
	agentv1.ErrorField_ERROR_FIELD_PRIVATE_KEY:       "privateKey",
	agentv1.ErrorField_ERROR_FIELD_DNS:               "dns",
	agentv1.ErrorField_ERROR_FIELD_DNS_DOMAINS:       "dnsDomains",
	agentv1.ErrorField_ERROR_FIELD_PROBE_URL:         "probeURL",
	agentv1.ErrorField_ERROR_FIELD_PROBE_TEXT:        "probeText",
	agentv1.ErrorField_ERROR_FIELD_PROBE_SIGNER:      "probeSigner",
	agentv1.ErrorField_ERROR_FIELD_PROBE_FINGERPRINT: "probeFingerprint",
	agentv1.ErrorField_ERROR_FIELD_IDENTITY:          "identity",
	agentv1.ErrorField_ERROR_FIELD_PASSWORD:          "password",
	agentv1.ErrorField_ERROR_FIELD_SERVER_ID:         "serverId",
	agentv1.ErrorField_ERROR_FIELD_IKE_ALGORITHMS:    "ikeAlgorithms",
	agentv1.ErrorField_ERROR_FIELD_ESP_ALGORITHMS:    "espAlgorithms",
	agentv1.ErrorField_ERROR_FIELD_SIGNATURES:        "signatures",
	agentv1.ErrorField_ERROR_FIELD_ADDRESS:           "address",
	agentv1.ErrorField_ERROR_FIELD_MASK:              "mask",
	agentv1.ErrorField_ERROR_FIELD_GATEWAY:           "gateway",
}

// MarshalError gives the frontend, as the cause of the error of a call, the
// value of the form osixia-atoll-agent refuses: {"field": "endpoint"}, which the form
// shows the message under. nil for any other error, which Wails then marshals
// as it does by default.
func MarshalError(err error) []byte {
	field, ok := errorFields[agentipc.ErrorFieldOf(err)]
	if !ok {
		return nil
	}
	b, _ := json.Marshal(struct {
		Field string `json:"field"`
	}{field})
	return b
}
