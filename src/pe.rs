//! Minimal, defensive parser for Windows PE (EXE/DLL) files: sections,
//! entropy, imports, Authenticode presence and overlay size.

use crate::util;

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub va: u32,
    pub vsize: u32,
    pub raw_ptr: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

impl Section {
    pub fn contains_rva(&self, rva: u32) -> bool {
        let size = self.vsize.max(self.raw_size) as u64;
        let va = self.va as u64;
        (rva as u64) >= va && (rva as u64) < va + size
    }
    pub fn is_exec(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }
    pub fn is_write(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // complete PE metadata, not every field drives a heuristic yet
pub struct PeInfo {
    pub is_64: bool,
    pub is_dll: bool,
    pub timestamp: u32,
    pub entry_point: u32,
    pub sections: Vec<Section>,
    /// (dll, function) pairs, dll lower-cased.
    pub imports: Vec<(String, String)>,
    pub has_signature: bool,
    pub overlay: usize,
}

fn rd16(d: &[u8], o: usize) -> Option<u16> {
    let b = d.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn rd32(d: &[u8], o: usize) -> Option<u32> {
    let b = d.get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

fn rd64(d: &[u8], o: usize) -> Option<u64> {
    let b = d.get(o..o.checked_add(8)?)?;
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

pub fn parse(d: &[u8]) -> Option<PeInfo> {
    if d.len() < 0x40 || &d[..2] != b"MZ" {
        return None;
    }
    let pe = rd32(d, 0x3c)? as usize;
    if d.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let nsec = rd16(d, coff + 2)? as usize;
    let timestamp = rd32(d, coff + 4)?;
    let opt_size = rd16(d, coff + 16)? as usize;
    let chars = rd16(d, coff + 18)?;
    let opt = coff + 20;
    let is_64 = match rd16(d, opt)? {
        0x20b => true,
        0x10b => false,
        _ => return None,
    };
    let entry_point = rd32(d, opt + 16)?;
    let (ndd_off, dd_off) = if is_64 { (opt + 108, opt + 112) } else { (opt + 92, opt + 96) };
    let ndd = rd32(d, ndd_off).unwrap_or(0).min(16) as usize;
    let dir = |i: usize| -> (u32, u32) {
        if i < ndd {
            (rd32(d, dd_off + i * 8).unwrap_or(0), rd32(d, dd_off + i * 8 + 4).unwrap_or(0))
        } else {
            (0, 0)
        }
    };

    let sec_off = opt + opt_size;
    let mut sections = Vec::new();
    for i in 0..nsec.min(96) {
        let s = sec_off + i * 40;
        let Some(h) = d.get(s..s + 40) else { break };
        let u = |a: usize| u32::from_le_bytes(h[a..a + 4].try_into().unwrap());
        let name = String::from_utf8_lossy(&h[..8]).trim_end_matches('\0').to_string();
        let (vsize, va, raw_size, raw_ptr, characteristics) = (u(8), u(12), u(16), u(20), u(36));
        let start = (raw_ptr as usize).min(d.len());
        let end = start.saturating_add(raw_size as usize).min(d.len());
        let entropy = util::entropy(&d[start..end]);
        sections.push(Section { name, va, vsize, raw_ptr, raw_size, characteristics, entropy });
    }

    let max_end = sections
        .iter()
        .map(|s| s.raw_ptr as usize + s.raw_size as usize)
        .max()
        .unwrap_or(0)
        .min(d.len());
    let (sig_off, sig_size) = dir(4);
    let has_signature = sig_off != 0 && sig_size != 0 && (sig_off as usize) < d.len();
    let mut overlay = d.len().saturating_sub(max_end);
    if has_signature {
        overlay = overlay.saturating_sub(sig_size as usize);
    }
    let (imp_rva, _) = dir(1);
    let imports = if imp_rva != 0 { parse_imports(d, &sections, imp_rva, is_64) } else { Vec::new() };

    Some(PeInfo {
        is_64,
        is_dll: chars & 0x2000 != 0,
        timestamp,
        entry_point,
        sections,
        imports,
        has_signature,
        overlay,
    })
}

fn rva_to_off(secs: &[Section], rva: u32) -> Option<usize> {
    secs.iter()
        .find(|s| s.contains_rva(rva))
        .map(|s| (rva - s.va) as usize + s.raw_ptr as usize)
}

fn read_cstr(d: &[u8], o: usize) -> String {
    let Some(s) = d.get(o..) else { return String::new() };
    let lim = s.len().min(512);
    let end = s[..lim].iter().position(|&b| b == 0).unwrap_or(lim);
    String::from_utf8_lossy(&s[..end]).into_owned()
}

fn parse_imports(d: &[u8], secs: &[Section], rva: u32, is_64: bool) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(mut off) = rva_to_off(secs, rva) else { return out };
    for _ in 0..1024 {
        let (Some(oft), Some(name_rva), Some(ft)) = (rd32(d, off), rd32(d, off + 12), rd32(d, off + 16)) else {
            break;
        };
        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        off += 20;
        let dll = rva_to_off(secs, name_rva).map(|o| read_cstr(d, o)).unwrap_or_default().to_lowercase();
        let thunk = if oft != 0 { oft } else { ft };
        let Some(mut t) = rva_to_off(secs, thunk) else { continue };
        let (step, ord_flag) = if is_64 { (8, 1u64 << 63) } else { (4, 1u64 << 31) };
        for _ in 0..8192 {
            let entry = if is_64 { rd64(d, t) } else { rd32(d, t).map(u64::from) };
            let Some(entry) = entry else { break };
            if entry == 0 {
                break;
            }
            if entry & ord_flag != 0 {
                out.push((dll.clone(), format!("#{}", entry & 0xffff)));
            } else if let Some(o) = rva_to_off(secs, (entry & 0x7fff_ffff) as u32) {
                out.push((dll.clone(), read_cstr(d, o + 2)));
            }
            t += step;
            if out.len() > 20_000 {
                return out;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_garbage() {
        assert!(super::parse(b"MZ not really a pe file at all, just text padding......").is_none());
        assert!(super::parse(b"hello").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn parses_own_test_binary() {
        let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let info = super::parse(&data).expect("test binary is a PE");
        assert!(!info.sections.is_empty());
        assert!(!info.imports.is_empty());
    }
}
