//! Texto UTF-16 com BOM, que os detectores de texto leem depois de convertido para UTF-8.

/// Texto UTF-16 com BOM (o `>` do PowerShell 5.1 grava UTF-16LE), convertido para UTF-8. `None` se os
/// bytes não começam por um BOM de UTF-16.
pub fn para_utf8(bytes: &[u8]) -> Option<Vec<u8>> {
    let (le, resto) = match bytes.strip_prefix(&[0xFF, 0xFE]) {
        Some(r) => (true, r),
        None => (false, bytes.strip_prefix(&[0xFE, 0xFF])?),
    };
    let unidades: Vec<u16> = resto
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            if le {
                u16::from_le_bytes(*p)
            } else {
                u16::from_be_bytes(*p)
            }
        })
        .collect();
    Some(String::from_utf16_lossy(&unidades).into_bytes())
}
