// Jackson Coxson
// Inspired by pymobiledevice3

use std::str::FromStr;

use rsa::{
    PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey,
    pkcs1::DecodeRsaPublicKey,
    pkcs1v15::SigningKey,
    pkcs8::{EncodePrivateKey, LineEnding, SubjectPublicKeyInfo},
};
use sha2_11::Sha256;
use x509_cert::{
    Certificate,
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    certificate::TbsCertificate,
    der::{EncodePem, asn1::GeneralizedTime},
    ext::{
        Extension, ToExtension,
        pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier},
    },
    name::Name,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoRef,
    time::{Time, Validity},
};

/// A self-issued CA certificate: subject key identifier, CA basic constraints and
/// keyCertSign/cRLSign key usage, with whatever subject name it is given (which may
/// be empty). `x509_cert::builder::profile::cabf::Root` requires a country,
/// organization and common name, which the lockdown certificates don't have.
struct LockdownRoot {
    subject: Name,
}

impl BuilderProfile for LockdownRoot {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut extensions = Vec::new();
        extensions
            .push(SubjectKeyIdentifier::try_from(spk)?.to_extension(&tbs.subject(), &extensions)?);
        extensions.push(
            BasicConstraints {
                ca: true,
                path_len_constraint: None,
            }
            .to_extension(&tbs.subject(), &extensions)?,
        );
        extensions.push(
            KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                .to_extension(&tbs.subject(), &extensions)?,
        );
        Ok(extensions)
    }
}

#[derive(Clone, Debug)]
pub struct CaReturn {
    pub host_cert: Vec<u8>,
    pub dev_cert: Vec<u8>,
    pub private_key: Vec<u8>,
}

pub fn make_cert(
    signing_key: &RsaPrivateKey,
    public_key: &RsaPublicKey,
    common_name: Option<&str>,
) -> Result<Certificate, Box<dyn std::error::Error>> {
    // Create subject/issuer name
    let name = match common_name {
        Some(name) => Name::from_str(&format!("CN={name}"))?,
        None => Name::default(),
    };

    // Set validity (10 years). We avoid `Validity::from_now` because it
    // calls `std::time::SystemTime::now()`, which panics at runtime on
    // wasm32-unknown-unknown. `web-time` is a zero-cost alias on native
    // and uses `Date.now()` on wasm.
    let lifetime = std::time::Duration::from_secs(
        365 * 9 * 24 * 60 * 60, // idk like 9 years
    );
    let now_unix = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map_err(|e| format!("system time before unix epoch: {e}"))?;
    let then_unix = now_unix + lifetime;
    let validity = Validity::new(
        Time::GeneralTime(GeneralizedTime::from_unix_duration(now_unix)?),
        Time::GeneralTime(GeneralizedTime::from_unix_duration(then_unix)?),
    );

    let signing_key = SigningKey::<Sha256>::new(signing_key.clone());
    let public_key = SubjectPublicKeyInfo::from_key(public_key)?;

    // Build certificate
    let cert = CertificateBuilder::new(
        LockdownRoot { subject: name },
        SerialNumber::new(&[1])?,
        validity,
        public_key,
    )?;

    // Sign the certificate
    let tbs_cert = cert.build(&signing_key)?;

    Ok(tbs_cert)
}

// Equivalent to dump_cert
fn dump_cert(cert: &Certificate) -> Result<String, Box<dyn std::error::Error>> {
    let b = cert.to_pem(LineEnding::LF)?;
    Ok(b)
}

pub(crate) fn generate_certificates(
    device_public_key_pem: &[u8],
    private_key: Option<RsaPrivateKey>,
) -> Result<CaReturn, Box<dyn std::error::Error>> {
    // Load device public key
    let device_public_key =
        RsaPublicKey::from_pkcs1_pem(std::str::from_utf8(device_public_key_pem)?)?;

    // Generate or use provided private key
    let private_key = match private_key {
        Some(p) => p,
        None => {
            let mut rng = rand::rng();
            RsaPrivateKey::new(&mut rng, 2048)?
        }
    };

    // Create CA cert
    let ca_public_key = RsaPublicKey::from(&private_key);
    let ca_cert = make_cert(&private_key, &ca_public_key, None)?;

    // Create device cert
    let dev_cert = make_cert(&private_key, &device_public_key, Some("Device"))?;

    Ok(CaReturn {
        host_cert: dump_cert(&ca_cert)?.into_bytes(),
        dev_cert: dump_cert(&dev_cert)?.into_bytes(),
        private_key: private_key
            .to_pkcs8_pem(LineEnding::LF)?
            .as_bytes()
            .to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use x509_cert::der::DecodePem;

    // the certificate extensions, in order: subject key identifier, basic constraints, key usage
    const EXTENSION_OIDS: [&str; 3] = ["2.5.29.14", "2.5.29.19", "2.5.29.15"];

    #[test]
    fn certificates_are_self_issued_cas_signed_by_the_host_key() {
        let mut rng = rand::rng();
        let device_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let device_pem = RsaPublicKey::from(&device_key)
            .to_pkcs1_pem(LineEnding::LF)
            .unwrap();

        let ca = generate_certificates(device_pem.as_bytes(), None).unwrap();

        let host = Certificate::from_pem(&ca.host_cert).unwrap();
        let device = Certificate::from_pem(&ca.dev_cert).unwrap();
        for (cert, subject) in [(&host, ""), (&device, "CN=Device")] {
            let tbs = cert.tbs_certificate();
            assert_eq!(tbs.subject().to_string(), subject);
            assert_eq!(tbs.issuer(), tbs.subject());
            let oids: Vec<_> = tbs
                .extensions()
                .unwrap()
                .iter()
                .map(|e| e.extn_id.to_string())
                .collect();
            assert_eq!(oids, EXTENSION_OIDS);
        }
        // the device certificate carries the device's key, the host one the host's
        assert_ne!(
            host.tbs_certificate().subject_public_key_info(),
            device.tbs_certificate().subject_public_key_info()
        );
        assert!(ca.private_key.starts_with(b"-----BEGIN PRIVATE KEY-----"));
    }
}
