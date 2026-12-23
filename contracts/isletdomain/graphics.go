package isletdomain

import (
	"bytes"
	"encoding/xml"
	"errors"
	"regexp"
)

// Only edit the two features of Atoll's libvirt models. Preserve all other
// devices, addresses, screen counts and labels from the inactive definition.
var (
	glElement    = regexp.MustCompile(`<gl\b[^<>]*/>`)
	accelElement = regexp.MustCompile(`<acceleration\b[^<>]*/>`)
	virtioModel  = regexp.MustCompile(`<model\s+type='virtio'[^<>]*>`)
)

// WithGraphics3D sets both SPICE GL and virtio acceleration. An empty node
// disables both. The caller checks libvirt's read-back.
func WithGraphics3D(raw []byte, node string) ([]byte, bool, error) {
	var def struct {
		Graphics []struct {
			Type string `xml:"type,attr"`
			GL   []struct {
				Enable string `xml:"enable,attr"`
				Node   string `xml:"rendernode,attr"`
			} `xml:"gl"`
		} `xml:"devices>graphics"`
		Models []struct {
			Type  string `xml:"type,attr"`
			Accel []struct {
				Enabled string `xml:"accel3d,attr"`
			} `xml:"acceleration"`
		} `xml:"devices>video>model"`
	}
	if err := xml.Unmarshal(raw, &def); err != nil {
		return nil, false, err
	}
	bad := errors.New("unexpected graphics in the islet definition")
	if len(def.Graphics) != 1 || def.Graphics[0].Type != "spice" || len(def.Models) == 0 {
		return nil, false, bad
	}
	gl := def.Graphics[0].GL
	count := 0
	for _, m := range def.Models {
		count += len(m.Accel)
	}
	if node == "" && len(gl) == 0 && count == 0 {
		return raw, false, nil
	}
	if len(def.Models) != 1 || def.Models[0].Type != "virtio" || len(gl) > 1 || count > 1 {
		return nil, false, bad
	}
	if node != "" && len(gl) == 1 && gl[0].Enable == "yes" && gl[0].Node == node && count == 1 && def.Models[0].Accel[0].Enabled == "yes" {
		return raw, false, nil
	}
	if len(glElement.FindAll(raw, -1)) != len(gl) || len(accelElement.FindAll(raw, -1)) != count {
		return nil, false, bad
	}
	raw = glElement.ReplaceAll(raw, nil)
	raw = accelElement.ReplaceAll(raw, nil)
	if node != "" {
		i, j := bytes.Index(raw, []byte("<video>")), bytes.Index(raw, []byte("</video>"))
		if i < 0 || j <= i {
			return nil, false, bad
		}
		models := virtioModel.FindAll(raw[i:j], -1)
		if len(models) != 1 || bytes.Count(raw, []byte("</graphics>")) != 1 {
			return nil, false, bad
		}
		model := string(models[0])
		accel := "<acceleration accel3d='yes'/>"
		if bytes.HasSuffix(models[0], []byte("/>")) {
			model = model[:len(model)-2] + ">"
			accel += "</model>"
		}
		raw = append(raw[:i], bytes.Replace(raw[i:], models[0], []byte(model+accel), 1)...)
		raw = bytes.Replace(raw, []byte("</graphics>"), []byte("<gl enable='yes' rendernode='"+Escape(node)+"'/></graphics>"), 1)
	}
	return raw, true, nil
}
