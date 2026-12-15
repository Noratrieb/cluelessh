use cluelessh_format::ParseError;

pub fn decode_paired<const A: usize, const B: usize>(
    data: &[u8],
) -> Result<(&[u8; A], &[u8; B]), ParseError> {
    if data.len() != A + B {
        return Err(ParseError(format!(
            "invalid length: {}, should be {A}+{B}",
            data.len()
        )));
    }

    let (a, b) = data.split_at(A);

    Ok((a.try_into().unwrap(), b.try_into().unwrap()))
}
