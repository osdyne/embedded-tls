use core::marker::PhantomData;

use crate::config::MaxFragmentLength;
use crate::extensions::messages::EncryptedExtensionsExtension;

use crate::TlsError;
use crate::parse_buffer::ParseBuffer;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct EncryptedExtensions<'a> {
    /// The maximum fragment length the server accepted (RFC 6066, section 4).
    pub max_fragment_length: Option<MaxFragmentLength>,
    _todo: PhantomData<&'a ()>,
}

impl<'a> EncryptedExtensions<'a> {
    pub fn parse(buf: &mut ParseBuffer<'a>) -> Result<EncryptedExtensions<'a>, TlsError> {
        let extensions = EncryptedExtensionsExtension::parse_vector::<16>(buf)?;
        let max_fragment_length = extensions.iter().find_map(|extension| match extension {
            EncryptedExtensionsExtension::MaxFragmentLength(length) => Some(*length),
            _ => None,
        });
        Ok(EncryptedExtensions {
            max_fragment_length,
            _todo: PhantomData,
        })
    }
}
