use crate::extensions::messages::CertificateRequestExtension;
use crate::parse_buffer::ParseBuffer;
use crate::{TlsError, unused};
use heapless::Vec;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CertificateRequestRef<'a> {
    pub(crate) request_context: &'a [u8],
}

impl<'a> CertificateRequestRef<'a> {
    pub fn parse(buf: &mut ParseBuffer<'a>) -> Result<CertificateRequestRef<'a>, TlsError> {
        let request_context_len = buf
            .read_u8()
            .map_err(|_| TlsError::InvalidCertificateRequest)?;
        let request_context = buf
            .slice(request_context_len as usize)
            .map_err(|_| TlsError::InvalidCertificateRequest)?;

        // Validate extensions
        let extensions = CertificateRequestExtension::parse_vector::<6>(buf)?;

        unused(extensions);
        Ok(Self {
            request_context: request_context.as_slice(),
        })
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CertificateRequest {
    pub(crate) request_context: Vec<u8, 256>,
}

impl<'a> TryFrom<CertificateRequestRef<'a>> for CertificateRequest {
    type Error = TlsError;
    fn try_from(cert: CertificateRequestRef<'a>) -> Result<Self, Self::Error> {
        let mut request_context = Vec::new();
        request_context
            .extend_from_slice(cert.request_context)
            .map_err(|_| {
                error!("CertificateRequest: InsufficientSpace");
                TlsError::InsufficientSpace
            })?;

        Ok(Self { request_context })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_with_signature_schemes_this_client_does_not_know_is_accepted() {
        // What an OpenSSL 4.1 server lists by default, SLH-DSA (0x0911..=0x091c) and
        // sm2sig_sm3 (0x0708) among them.
        const SCHEMES: [u16; 33] = [
            0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x081a, 0x081b, 0x081c,
            0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0911, 0x0912,
            0x0913, 0x0914, 0x0915, 0x0916, 0x0917, 0x0918, 0x0919, 0x091a, 0x091b, 0x091c, 0x0708,
        ];
        let list_len = 2 * SCHEMES.len() as u16;
        // An empty certificate_request_context, then the extensions: only signature_algorithms.
        let mut message = std::vec![0];
        message.extend_from_slice(&(list_len + 6).to_be_bytes());
        message.extend_from_slice(&[0x00, 0x0d]);
        message.extend_from_slice(&(list_len + 2).to_be_bytes());
        message.extend_from_slice(&list_len.to_be_bytes());
        for scheme in SCHEMES {
            message.extend_from_slice(&scheme.to_be_bytes());
        }

        let result = CertificateRequestRef::parse(&mut ParseBuffer::new(&message));

        assert!(result.is_ok(), "{:?}", result.err());
    }
}
