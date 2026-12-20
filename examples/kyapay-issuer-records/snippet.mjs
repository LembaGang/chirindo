import { openIssuerRecords } from "@headlessoracle/chirindo/issuer-records";

const records = openIssuerRecords({
  dir: "/var/lib/kyapay-issuer-records",
  issuer: "https://example.net/pay_token_issuer",
  witnesses: [{
    baseUrl: "https://api.headlessoracle.com",
    name: "headlessoracle.com",
    pinnedKey: "03dc27993a2c90856cdeb45e228ac065f18f69f0933c917b2336c1e75712f178",
  }],
});

// Wherever you already write a Section 5 record, also:
records.append({ type: "issuance", iss, jti, iat, exp, sub, aud, tsi, hid_id, apd_id, aid_id, relied_on });
