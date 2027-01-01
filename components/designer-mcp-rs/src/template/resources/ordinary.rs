//! Narrow Format15 writer for an ordinary form. The table must address
//! four consecutive, exact-sized blocks, with the module last.
use crate::resource::{Check, need, pair, word};
const FORMAT: &str = "ORDINARY_MODULE_FORMAT";
const LAST: usize = 0x7fff_ffff;

fn block(data:&[u8], offset:usize, len:usize) -> Check<usize> {
    let end = offset.checked_add(31).and_then(|n|n.checked_add(len)).ok_or(FORMAT)?;
    let header = format!("\r\n{len:08x} {len:08x} 7fffffff \r\n");
    need(len>0 && end<=data.len() && data.get(offset..offset+31)==Some(header.as_bytes()),FORMAT)?;
    Ok(end)
}

fn split(data:&[u8]) -> Check<(usize,&[u8])> {
    need(word(data,8,4)?==2 &&
        data.get(16..47)==Some(b"\r\n00000018 00000200 7fffffff \r\n"),FORMAT)?;
    // The existing chain reader independently verifies page boundaries,
    // ownership, stream names and the absence of surplus blocks.
    let fields = pair(data)?;
    let layout = fields.get("form").ok_or(FORMAT)?;
    let module = fields.get("module").ok_or(FORMAT)?;
    let mut at = 47+512;
    let mut tail = 0;
    for (entry,name,stream) in [(47,"form",layout),(59,"module",module)] {
        need(word(data,entry,4)?==at && word(data,entry+8,4)?==LAST,FORMAT)?;
        let key = name.encode_utf16().flat_map(u16::to_le_bytes).chain([0;4]).collect::<Vec<_>>();
        let end = block(data,at,20+key.len())?;
        need(data.get(at+51..end)==Some(key.as_slice()) && word(data,entry+4,4)?==end,FORMAT)?;
        tail = end;
        at = block(data,tail,stream.len())?;
        need(data.get(tail+31..at)==Some(stream.as_slice()),FORMAT)?;
    }
    need(at==data.len(),FORMAT)?;
    Ok((tail,&data[tail+31..]))
}

fn put(prefix:&[u8], module:&[u8]) -> Vec<u8> {
    let len = module.len();
    let mut file = prefix.to_vec();
    file.extend_from_slice(format!("\r\n{len:08x} {len:08x} 7fffffff \r\n").as_bytes());
    file.extend_from_slice(module);
    file
}

pub(super) fn replace(saved:&[u8], expected:&str, candidate:&[u8]) -> Check<Vec<u8>> {
    let (at,old) = split(saved)?;
    super::validate_change(old,expected,candidate)?;
    let output = put(&saved[..at],candidate);
    need(output.len() as u64<=super::SIZE,FORMAT)?;
    let (next,body) = split(&output)?;
    need(at==next && body==candidate && output[..next]==saved[..at]
        && put(&output[..next],old)==saved,FORMAT)?;
    Ok(output)
}
