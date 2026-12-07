// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::File,
    io::{Cursor, Read as _},
    path::Path,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use png::{BitDepth, ColorType, Decoder, Encoder, Limits, Transformations};
use qrcode::{Color, QrCode};
use serde::Serialize;
use specta::Type;

use super::SharedVaultReviewError;

const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SIDE: u32 = 2048;
const MAX_PIXELS: usize = MAX_SIDE as usize * MAX_SIDE as usize;

/// A selected safety-code file could not be read or decoded.
#[derive(Debug, thiserror::Error, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum TeammateQrError {
    /// The selected file could not be opened or read.
    #[error("The selected file could not be read.")]
    FileUnavailable,
    /// The file was outside the supported PNG bounds or had no unique safety QR.
    #[error("Select a PNG containing one teammate safety QR code.")]
    InvalidImage,
}

pub(super) fn safety_qr_image(payload: &str) -> Result<String, SharedVaultReviewError> {
    let png = encode_png(payload).map_err(|_| SharedVaultReviewError::InvalidEvidence)?;
    Ok(format!("data:image/png;base64,{}", STANDARD.encode(png)))
}

fn encode_png(payload: &str) -> Result<Vec<u8>, TeammateQrError> {
    const QUIET_ZONE: usize = 4;
    const SCALE: usize = 6;
    let code = QrCode::new(payload.as_bytes()).map_err(|_| TeammateQrError::InvalidImage)?;
    let modules = code.width();
    let side = (modules + 2 * QUIET_ZONE) * SCALE;
    let mut pixels = vec![255; side * side];
    for (index, color) in code.to_colors().into_iter().enumerate() {
        if color == Color::Dark {
            let x = (index % modules + QUIET_ZONE) * SCALE;
            let y = (index / modules + QUIET_ZONE) * SCALE;
            for row in y..y + SCALE {
                pixels[row * side + x..row * side + x + SCALE].fill(0);
            }
        }
    }
    let mut output = Vec::new();
    let mut encoder = Encoder::new(&mut output, side as u32, side as u32);
    encoder.set_color(ColorType::Grayscale);
    encoder.set_depth(BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|_| TeammateQrError::InvalidImage)?;
    writer.write_image_data(&pixels).map_err(|_| TeammateQrError::InvalidImage)?;
    writer.finish().map_err(|_| TeammateQrError::InvalidImage)?;
    Ok(output)
}

/// Read one explicitly selected local PNG and return its public comparison value.
///
/// # Errors
/// Rejects unreadable files, oversized images, and absent, ambiguous or invalid codes.
pub fn read_teammate_safety_qr(path: &Path) -> Result<String, TeammateQrError> {
    let file = File::open(path).map_err(|_| TeammateQrError::FileUnavailable)?;
    if !file.metadata().map_err(|_| TeammateQrError::FileUnavailable)?.is_file() {
        return Err(TeammateQrError::FileUnavailable);
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| TeammateQrError::FileUnavailable)?;
    decode_png(&bytes)
}

fn decode_png(bytes: &[u8]) -> Result<String, TeammateQrError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(TeammateQrError::InvalidImage);
    }
    let invalid = |_| TeammateQrError::InvalidImage;
    let mut decoder = Decoder::new(Cursor::new(bytes));
    decoder.set_limits(Limits { bytes: MAX_PIXELS * 4 });
    decoder.set_ignore_text_chunk(true);
    decoder.set_transformations(Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().map_err(invalid)?;
    let info = reader.info();
    if info.width > MAX_SIDE || info.height > MAX_SIDE || info.is_animated() {
        return Err(TeammateQrError::InvalidImage);
    }
    let limit = reader.output_buffer_size().ok_or(TeammateQrError::InvalidImage)?;
    let mut bytes = vec![0; limit];
    let frame = reader.next_frame(&mut bytes).map_err(invalid)?;
    let channels = frame.color_type.samples();
    let mut image = rqrr::PreparedImage::prepare_from_greyscale(
        frame.width as usize,
        frame.height as usize,
        |x, y| {
            let start = y * frame.line_size + x * channels;
            let pixel = &bytes[start..start + channels];
            let shade = if channels >= 3 {
                (u16::from(pixel[0]) * 77 + u16::from(pixel[1]) * 150 + u16::from(pixel[2]) * 29)
                    / 256
            } else {
                u16::from(pixel[0])
            };
            if channels == 2 || channels == 4 {
                let alpha = u16::from(pixel[channels - 1]);
                ((shade * alpha + 255 * (255 - alpha)) / 255) as u8
            } else {
                shade as u8
            }
        },
    );
    let grids = image.detect_grids();
    let [grid] = grids.as_slice() else {
        return Err(TeammateQrError::InvalidImage);
    };
    let (_, text) = grid.decode().map_err(|_| TeammateQrError::InvalidImage)?;
    let fingerprints = text.strip_prefix("splsafety2:").ok_or(TeammateQrError::InvalidImage)?;
    if fingerprints.len() != 128
        || !fingerprints.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(TeammateQrError::InvalidImage);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_safety_png_round_trips_and_rejects_other_content() {
        let proof = format!("splsafety2:{}", "0123456789abcdef".repeat(8));
        let png = encode_png(&proof).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("teammate.png");
        std::fs::write(&path, &png).unwrap();
        assert_eq!(read_teammate_safety_qr(&path).unwrap(), proof);
        assert!(matches!(decode_png(&png[..20]), Err(TeammateQrError::InvalidImage)));
        assert!(matches!(
            decode_png(&encode_png("https://example.invalid").unwrap()),
            Err(TeammateQrError::InvalidImage)
        ));
        assert!(matches!(
            decode_png(&vec![0; MAX_FILE_BYTES + 1]),
            Err(TeammateQrError::InvalidImage)
        ));
        let mut image = Vec::new();
        let mut encoder = Encoder::new(&mut image, MAX_SIDE + 1, 1);
        encoder.set_color(ColorType::Grayscale);
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(&vec![0; MAX_SIDE as usize + 1]).unwrap();
        writer.finish().unwrap();
        assert!(matches!(decode_png(&image), Err(TeammateQrError::InvalidImage)));
    }
}
