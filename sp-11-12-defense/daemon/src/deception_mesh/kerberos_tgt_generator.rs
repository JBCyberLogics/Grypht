use super::decoy_factory::DecoyFactory;
use super::error::DeceptionError;

pub struct KerberosTgtGenerator {
    factory: DecoyFactory,
}

struct DerEncoder {
    buf: Vec<u8>,
}

impl DerEncoder {
    fn new() -> Self {
        DerEncoder { buf: Vec::new() }
    }

    fn encode_tag(&mut self, tag: u8, constructed: bool, content: &[u8]) {
        let tag_byte = if constructed { tag | 0x20 } else { tag };
        self.buf.push(tag_byte);
        self.encode_length(content.len());
        self.buf.extend_from_slice(content);
    }

    fn encode_length(&mut self, len: usize) {
        if len < 0x80 {
            self.buf.push(len as u8);
        } else if len < 0x100 {
            self.buf.push(0x81);
            self.buf.push(len as u8);
        } else if len < 0x10000 {
            self.buf.push(0x82);
            self.buf.push((len >> 8) as u8);
            self.buf.push((len & 0xFF) as u8);
        } else {
            self.buf.push(0x84);
            self.buf.push((len >> 24) as u8);
            self.buf.push((len >> 16) as u8);
            self.buf.push((len >> 8) as u8);
            self.buf.push((len & 0xFF) as u8);
        }
    }

    fn encode_integer(&mut self, value: u64) {
        let bytes = value.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let trimmed = &bytes[start..];
        let mut data = Vec::from(trimmed);
        if data.is_empty() {
            data.push(0);
        } else if data[0] & 0x80 != 0 {
            data.insert(0, 0);
        }
        self.encode_tag(0x02, false, &data);
    }

    fn encode_octet_string(&mut self, value: &[u8]) {
        self.encode_tag(0x04, false, value);
    }

    fn encode_general_string(&mut self, value: &str) {
        self.encode_tag(0x1B, false, value.as_bytes());
    }

    fn encode_context_tag(&mut self, tag: u8, constructed: bool, content: &[u8]) {
        let tag_byte = if constructed { 0xA0 | tag } else { 0x80 | tag };
        self.buf.push(tag_byte);
        self.encode_length(content.len());
        self.buf.extend_from_slice(content);
    }

    fn encode_context_explicit(&mut self, tag: u8, content: &[u8]) {
        self.encode_context_tag(tag, true, content);
    }

    fn encode_sequence(&mut self, items: &[u8]) {
        self.encode_tag(0x10, true, items);
    }

    fn encode_application_tag(&mut self, tag: u8, content: &[u8]) {
        let tag_byte = 0x40 | tag;
        self.buf.push(tag_byte);
        self.encode_length(content.len());
        self.buf.extend_from_slice(content);
    }

    fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

impl KerberosTgtGenerator {
    pub fn new() -> Self {
        KerberosTgtGenerator {
            factory: DecoyFactory::new(),
        }
    }

    pub fn generate(&self) -> Result<Vec<u8>, DeceptionError> {
        let realm = format!(
            "GRYPHT.LOCAL.{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        );
        let username = format!("canary_{:x}", rand::random::<u32>());
        Ok(self.create_kerberos_tgt(&realm, &username))
    }

    fn create_kerberos_tgt(&self, realm: &str, username: &str) -> Vec<u8> {
        // Build a proper ASN.1 DER-encoded Kerberos TGT per RFC 4120
        // Ticket ::= [APPLICATION 1] SEQUENCE {
        //   tkt-vno   [0] INTEGER (5),
        //   realm     [1] Realm,
        //   sname     [2] PrincipalName,
        //   enc-part  [3] EncryptedData
        // }

        let mut enc = DerEncoder::new();

        // tkt-vno [0] INTEGER 5
        let mut tkt_vno_enc = DerEncoder::new();
        tkt_vno_enc.encode_integer(5);
        enc.encode_context_explicit(0, &tkt_vno_enc.into_vec());

        // realm [1] Realm (GeneralString)
        let mut realm_enc = DerEncoder::new();
        realm_enc.encode_general_string(realm);
        enc.encode_context_explicit(1, &realm_enc.into_vec());

        // sname [2] PrincipalName ::= SEQUENCE {
        //   name-type   [0] INTEGER,
        //   name-string [1] SEQUENCE OF KerberosString
        // }
        let mut sname_enc = DerEncoder::new();
        // name-type [0] INTEGER (1 = NT_PRINCIPAL)
        let mut nt_enc = DerEncoder::new();
        nt_enc.encode_integer(1);
        sname_enc.encode_context_explicit(0, &nt_enc.into_vec());
        // name-string [1] SEQUENCE OF KerberosString
        let mut ns_enc = DerEncoder::new();
        let mut name_seq = DerEncoder::new();
        let mut name_gen = DerEncoder::new();
        name_gen.encode_general_string(username);
        name_seq.encode_tag(0x10, true, &name_gen.into_vec());
        ns_enc.encode_context_explicit(1, &name_seq.into_vec());
        // wrap in sequence
        let mut sname_outer = DerEncoder::new();
        sname_outer.encode_sequence(&sname_enc.into_vec());
        enc.encode_context_explicit(2, &sname_outer.into_vec());

        // enc-part [3] EncryptedData ::= SEQUENCE {
        //   etype   [0] INTEGER (18 = AES256),
        //   kvno    [1] INTEGER (optional),
        //   cipher  [2] OCTET STRING
        // }
        let mut enc_part = DerEncoder::new();
        // etype [0] INTEGER 18 (AES256-CTS-HMAC-SHA1-96)
        let mut etype_enc = DerEncoder::new();
        etype_enc.encode_integer(18);
        enc_part.encode_context_explicit(0, &etype_enc.into_vec());
        // cipher [2] OCTET STRING (random encrypted data)
        let mut cipher_enc = DerEncoder::new();
        let cipher_data: Vec<u8> = (0..256).map(|_| rand::random::<u8>()).collect();
        cipher_enc.encode_octet_string(&cipher_data);
        enc_part.encode_context_explicit(2, &cipher_enc.into_vec());
        let mut enc_part_outer = DerEncoder::new();
        enc_part_outer.encode_sequence(&enc_part.into_vec());
        enc.encode_context_explicit(3, &enc_part_outer.into_vec());

        // Wrap in [APPLICATION 1] SEQUENCE
        let mut outer = DerEncoder::new();
        outer.encode_application_tag(1, &enc.into_vec());

        let mut result = outer.into_vec();
        // Add magic prefix for detection
        let magic = b"GRYPHT_KRB_TGT";
        let mut final_blob = Vec::with_capacity(magic.len() + result.len());
        final_blob.extend_from_slice(magic);
        final_blob.extend_from_slice(&result);
        final_blob
    }

    pub fn generate_ticket_cache(&self, count: u8) -> Result<Vec<Vec<u8>>, DeceptionError> {
        let mut tickets = Vec::with_capacity(count as usize);
        for _ in 0..count {
            tickets.push(self.generate()?);
        }
        Ok(tickets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_returns_non_empty() {
        let gen = KerberosTgtGenerator::new();
        let result = gen.generate().unwrap();
        assert!(!result.is_empty());
        let magic = b"GRYPHT_KRB_TGT";
        assert_eq!(&result[..magic.len()], magic);
    }

    #[test]
    fn test_generate_proper_der_structure() {
        let gen = KerberosTgtGenerator::new();
        let result = gen.generate().unwrap();
        let magic = b"GRYPHT_KRB_TGT";
        let der_bytes = &result[magic.len()..];
        // First byte should be 0x61 = APPLICATION 1 constructed
        assert_eq!(der_bytes[0], 0x61, "Expected APPLICATION 1 tag");
        // Length should be valid
        assert!(der_bytes[1] > 0, "Length should be non-zero");
    }

    #[test]
    fn test_generate_ticket_cache_returns_correct_count() {
        let gen = KerberosTgtGenerator::new();
        let tickets = gen.generate_ticket_cache(3).unwrap();
        assert_eq!(tickets.len(), 3);
        let magic = b"GRYPHT_KRB_TGT";
        for ticket in &tickets {
            assert!(!ticket.is_empty());
            assert_eq!(&ticket[..magic.len()], magic);
        }
    }

    #[test]
    fn test_generate_ticket_cache_empty() {
        let gen = KerberosTgtGenerator::new();
        let tickets = gen.generate_ticket_cache(0).unwrap();
        assert!(tickets.is_empty());
    }

    #[test]
    fn test_generate_unique_each_call() {
        let gen = KerberosTgtGenerator::new();
        let t1 = gen.generate().unwrap();
        let t2 = gen.generate().unwrap();
        assert_ne!(t1, t2);
    }

    #[test]
    fn test_der_encoder_basic() {
        // Encode a simple INTEGER 5, should be 0x02 0x01 0x05
        let mut enc = DerEncoder::new();
        enc.encode_integer(5);
        let bytes = enc.into_vec();
        assert_eq!(bytes, vec![0x02, 0x01, 0x05]);
    }

    #[test]
    fn test_der_encoder_sequence() {
        // Encode SEQUENCE { INTEGER 1 }
        let mut enc = DerEncoder::new();
        let mut inner = DerEncoder::new();
        inner.encode_integer(1);
        enc.encode_sequence(&inner.into_vec());
        let bytes = enc.into_vec();
        // 0x30 = SEQUENCE tag, 0x03 = length, 0x02 0x01 0x01 = INTEGER 1
        assert_eq!(bytes, vec![0x30, 0x03, 0x02, 0x01, 0x01]);
    }
}
