package secdesk

import (
	"bytes"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
)

// EncodeBGRAToPNG converts top-down 32-bit BGRA pixels (from GDI CreateDIBSection)
// into a PNG byte slice suitable for mobile approval UI embedding.
func EncodeBGRAToPNG(bgra []byte, w, h int) ([]byte, error) {
	img, err := bgraToNRGBA(bgra, w, h)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeBGRAToJPEG converts top-down 32-bit BGRA pixels into a JPEG byte slice.
func EncodeBGRAToJPEG(bgra []byte, w, h, quality int) ([]byte, error) {
	img, err := bgraToNRGBA(bgra, w, h)
	if err != nil {
		return nil, err
	}
	if quality <= 0 || quality > 100 {
		quality = 80
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func bgraToNRGBA(bgra []byte, w, h int) (*image.NRGBA, error) {
	if w <= 0 || h <= 0 || len(bgra) != w*h*4 {
		return nil, errors.New("secdesk: invalid BGRA buffer dimensions")
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	dst := img.Pix
	for i := 0; i < len(bgra); i += 4 {
		dst[i+0] = bgra[i+2] // R
		dst[i+1] = bgra[i+1] // G
		dst[i+2] = bgra[i+0] // B
		dst[i+3] = 255       // Opaque alpha (GDI 32-bit DIB often leaves alpha 0)
	}
	return img, nil
}
