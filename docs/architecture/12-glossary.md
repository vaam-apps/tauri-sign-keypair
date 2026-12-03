# Glossary

## Vocabulary, once

You can read everything else once you have these seven terms.

| Term               | Plain meaning                                                                                                                                                                                           |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Key pair**       | Two matched numbers. The **private key** makes signatures; the **public key** checks them. Knowing the public one tells you nothing useful about the private one.                                       |
| **Signing**        | Running a message + the private key through a formula to get a short tag — the *signature*. Anyone with the public key can confirm the tag matches that exact message.                                  |
| **P-256**          | The specific maths (an elliptic curve) used here. Apple's Secure Enclave supports only this curve, and the JWS standard for `ES256` requires exactly this curve — a lucky alignment.                    |
| **ES256**          | "ECDSA using P-256 and SHA-256." The signature scheme this plugin implements.                                                                                                                           |
| **JWS**            | JSON Web Signature. A standard way to package `header.payload.signature` into one URL-safe string that any backend library can verify.                                                                  |
| **Secure element** | A separate chip (or isolated CPU mode) that stores keys and does crypto. The main OS can ask it to sign but cannot read the key out. Android calls it TEE/StrongBox; Apple calls it the Secure Enclave. |
| **Extractable**    | Whether the private key can be read out as bytes. A key in a file is extractable. A key in a secure element is not. This single property is what the plugin is about.                                   |
