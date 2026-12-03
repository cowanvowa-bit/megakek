//! Minimal equivalent of Minecraft's `FriendlyByteBuf` (big-endian, VarInt lengths).

use std::fmt;
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Eof,
    VarIntTooLong,
    TooLong { max: usize, got: i64 },
    InvalidUtf8,
    InvalidValue(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Eof => write!(f, "unexpected end of buffer"),
            DecodeError::VarIntTooLong => write!(f, "VarInt is too long"),
            DecodeError::TooLong { max, got } => write!(f, "length {got} exceeds maximum {max}"),
            DecodeError::InvalidUtf8 => write!(f, "invalid UTF-8"),
            DecodeError::InvalidValue(w) => write!(f, "invalid value: {w}"),
        }
    }
}

impl std::error::Error for DecodeError {}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.remaining() < n {
            return Err(DecodeError::Eof);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let b = self.read_bytes(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(b);
        Ok(a)
    }

    pub fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, DecodeError> {
        Ok(self.read_u8()? != 0)
    }

    pub fn read_i32(&mut self) -> Result<i32, DecodeError> {
        Ok(i32::from_be_bytes(self.array()?))
    }

    pub fn read_i64(&mut self) -> Result<i64, DecodeError> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    pub fn read_f32(&mut self) -> Result<f32, DecodeError> {
        Ok(f32::from_be_bytes(self.array()?))
    }

    pub fn read_f64(&mut self) -> Result<f64, DecodeError> {
        Ok(f64::from_be_bytes(self.array()?))
    }

    pub fn read_uuid(&mut self) -> Result<Uuid, DecodeError> {
        let hi = u64::from_be_bytes(self.array()?);
        let lo = u64::from_be_bytes(self.array()?);
        Ok(Uuid::from_u64_pair(hi, lo))
    }

    pub fn read_varint(&mut self) -> Result<i32, DecodeError> {
        let mut v: u32 = 0;
        for i in 0..5 {
            let b = self.read_u8()?;
            v |= ((b & 0x7F) as u32) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(v as i32);
            }
        }
        Err(DecodeError::VarIntTooLong)
    }

    pub fn read_byte_array(&mut self, max: usize) -> Result<Vec<u8>, DecodeError> {
        let len = self.read_varint()?;
        if len < 0 || len as usize > max {
            return Err(DecodeError::TooLong { max, got: len as i64 });
        }
        Ok(self.read_bytes(len as usize)?.to_vec())
    }

    /// `max_chars` is the maximum number of UTF-16 code units, like in Minecraft.
    pub fn read_utf(&mut self, max_chars: usize) -> Result<String, DecodeError> {
        let len = self.read_varint()?;
        let max_bytes = max_chars * 3;
        if len < 0 || len as usize > max_bytes {
            return Err(DecodeError::TooLong { max: max_bytes, got: len as i64 });
        }
        let bytes = self.read_bytes(len as usize)?;
        let s = std::str::from_utf8(bytes).map_err(|_| DecodeError::InvalidUtf8)?;
        if s.encode_utf16().count() > max_chars {
            return Err(DecodeError::TooLong { max: max_chars, got: s.len() as i64 });
        }
        Ok(s.to_owned())
    }
}

#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(v as u8);
    }

    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_f32(&mut self, v: f32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_f64(&mut self, v: f64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_uuid(&mut self, id: Uuid) {
        let (hi, lo) = id.as_u64_pair();
        self.buf.extend_from_slice(&hi.to_be_bytes());
        self.buf.extend_from_slice(&lo.to_be_bytes());
    }

    pub fn write_varint(&mut self, value: i32) {
        let mut v = value as u32;
        loop {
            if v & !0x7F == 0 {
                self.buf.push(v as u8);
                return;
            }
            self.buf.push(((v & 0x7F) | 0x80) as u8);
            v >>= 7;
        }
    }

    pub fn write_byte_array(&mut self, data: &[u8]) {
        self.write_varint(data.len() as i32);
        self.buf.extend_from_slice(data);
    }

    pub fn write_utf(&mut self, s: &str) {
        self.write_byte_array(s.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0, 1, 127, 128, 300, 2_097_151, i32::MAX, -1, i32::MIN] {
            let mut w = Writer::new();
            w.write_varint(v);
            let b = w.into_bytes();
            assert_eq!(Reader::new(&b).read_varint().unwrap(), v);
        }
    }

    #[test]
    fn uuid_roundtrip() {
        let id = Uuid::from_u64_pair(0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210);
        let mut w = Writer::new();
        w.write_uuid(id);
        let b = w.into_bytes();
        assert_eq!(&b[..8], &0x0123_4567_89AB_CDEFu64.to_be_bytes());
        assert_eq!(Reader::new(&b).read_uuid().unwrap(), id);
    }

    #[test]
    fn byte_array_limit() {
        let mut w = Writer::new();
        w.write_byte_array(&[1, 2, 3]);
        let b = w.into_bytes();
        assert!(Reader::new(&b).read_byte_array(2).is_err());
        assert_eq!(Reader::new(&b).read_byte_array(3).unwrap(), vec![1, 2, 3]);
    }
}
