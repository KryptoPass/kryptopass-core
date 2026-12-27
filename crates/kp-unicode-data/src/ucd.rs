//! The format shared by the files of the Unicode Character Database:
//! `code points ; value # comment`.

use std::ops::RangeInclusive;

use crate::DataError;

/// A range of code points and its value. Code points are numbers because
/// some files also cover surrogates, which are not characters.
pub type Entry<'a> = (RangeInclusive<u32>, &'a str);

/// Every entry of a file such as `Scripts.txt` or `Blocks.txt`, in its order.
pub fn entries(file: &str) -> Result<Vec<Entry<'_>>, DataError> {
    lines(file)
        .map(|(line, points, rest)| {
            let (first, last) = points.split_once("..").unwrap_or((points, points));
            let parse = |hex: &str| {
                u32::from_str_radix(hex, 16).map_err(|_| DataError::Line(line.to_owned()))
            };
            // Some files add more fields after the value.
            let value = rest.split(';').next().unwrap_or_default().trim();
            Ok((parse(first)?..=parse(last)?, value))
        })
        .collect()
}

/// The characters with `property` in a file such as `PropList.txt`.
pub fn with_property(file: &str, property: &str) -> Result<Vec<char>, DataError> {
    Ok(entries(file)?
        .into_iter()
        .filter(|(_, value)| *value == property)
        .flat_map(|(range, _)| range.filter_map(char::from_u32))
        .collect())
}

/// Lines with data: the whole line, its first field and what follows it.
pub(crate) fn lines(file: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    file.trim_start_matches('\u{FEFF}')
        .lines()
        .filter_map(|line| {
            let data = line.split('#').next()?.trim();
            if data.is_empty() {
                return None;
            }
            let (first, rest) = data.split_once(';').unwrap_or((data, ""));
            Some((line, first.trim(), rest.trim()))
        })
}

/// A character written as its hexadecimal code point.
pub(crate) fn character(hex: &str) -> Option<char> {
    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ranges_single_points_and_extra_fields() {
        let file = "\u{FEFF}# header\n\n0041..0043 ; Latin # letters\n00AA; InCB; Extend\n";
        assert_eq!(
            entries(file),
            Ok(vec![(0x41..=0x43, "Latin"), (0xAA..=0xAA, "InCB")])
        );
    }

    #[test]
    fn a_malformed_line_is_an_error() {
        assert_eq!(
            entries("00ZZ ; Latin"),
            Err(DataError::Line("00ZZ ; Latin".to_owned()))
        );
    }
}
