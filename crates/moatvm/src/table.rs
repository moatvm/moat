//! Tables for people.

use std::io::{self, Write};

/// Writes a header and rows of the same length in columns that are as wide as they have to be.
pub fn write(out: &mut dyn Write, header: &[&str], rows: &[Vec<String>]) -> io::Result<()> {
    let header: Vec<_> = header.iter().map(|&name| name.to_owned()).collect();
    let rows: Vec<_> = std::iter::once(&header).chain(rows).collect();
    let width = |column: usize| {
        let cells = rows.iter().filter_map(|row| row.get(column));
        cells.map(|cell| cell.chars().count()).max().unwrap_or(0)
    };
    let widths: Vec<_> = (0..header.len()).map(width).collect();
    for row in rows {
        let line: String = row
            .iter()
            .zip(&widths)
            .map(|(cell, &width)| format!("{cell:width$}  "))
            .collect();
        writeln!(out, "{}", line.trim_end())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_are_as_wide_as_their_cells() {
        let row = |cells: [&str; 5]| cells.map(str::to_owned).to_vec();
        let rows = [
            row(["3f9a2c", "claude", "attached", "5m", "/home/jane/project"]),
            row(["b20c11", "claude", "no terminal", "1h02m", "/srv/x"]),
        ];
        let mut out = Vec::new();
        write(&mut out, &["SESSION", "AGENT", "STATE", "SINCE", "REPOSITORY"], &rows).expect("write");
        let want = "\
SESSION  AGENT   STATE        SINCE  REPOSITORY
3f9a2c   claude  attached     5m     /home/jane/project
b20c11   claude  no terminal  1h02m  /srv/x
";
        assert_eq!(String::from_utf8(out).expect("text"), want);
    }
}
