package usbvm

// HidReportSize is the size of a report of the FIDO function of a security
// key (FIDO CTAP, « USB HID »), as the report descriptor osixia-atoll-agent gives
// the computer declares it (uhid.FIDODescriptor).
const HidReportSize = 64

// ValidOutputReport tells whether data is a report to send to a key: its
// number, 0, then a whole report.
func ValidOutputReport(data []byte) bool {
	return len(data) == HidReportSize+1 && data[0] == 0
}

// ValidInputReport tells whether data is a report a key sent: a whole one.
func ValidInputReport(data []byte) bool {
	return len(data) == HidReportSize
}
