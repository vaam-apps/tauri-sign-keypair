# Understanding `tauri-plugin-sign-keypair`

Written for someone who has **not** worked with device keys, secure elements or
JWS before. It starts from "what is a signature" and ends at "why is there a
`hardware_backed` boolean and why does it matter".

Read in order:

| #   | Document                                       | What it answers                                                                                    |
| --- | ---------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| 1   | **[The problem](01-the-problem.md)**           | What is this for? What is a device-bound key, and why not just store a password?                   |
| 2   | **[How it works](02-how-it-works.md)**         | What actually happens when you call `signCompactJws()`. The layers, the data, the diagrams.        |
| 3   | **[Platforms](03-platforms.md)**               | Six targets, four levels of protection. What each one really gives you.                            |
| 4   | **[The two-key model](04-two-key-model.md)**   | Why two keys instead of one, and what breaks if you use one.                                       |
| 5   | **[How we know it works](05-verification.md)** | Testing strategy: known-answer vectors, cross-validation, and what an emulator can't prove.        |
| 7   | **[Linux TPM](07-linux-tpm.md)**               | The TPM backend behind the off-by-default `linux-tpm` flag: its design, what could and could not be verified, and how to validate it. |


---

## The one-paragraph version

Your backend wants to know that a request really came from *this* phone. So the
phone holds a private key and signs each request; the backend holds the matching
public key and checks the signature. The whole scheme collapses if the private
key can be copied off the device. So this plugin never lets the key exist
outside the phone's **secure element**. That is a separate chip that generates
the key internally, signs on request, and has no API to export it. When a platform has
no such chip, the plugin says so honestly rather than pretending.

```mermaid
flowchart LR
    subgraph Device["📱 Device"]
        App["Your app<br/>(WebView + Rust)"]
        SE["🔒 Secure element<br/>private key lives here<br/><i>and cannot leave</i>"]
    end
    Backend["☁️ Your backend<br/>holds the public key"]

    App -->|"1· here are some bytes,<br/>please sign them"| SE
    SE -->|"2· signature<br/>(the key itself never comes back)"| App
    App -->|"3· request + signature"| Backend
    Backend -->|"4· verifies with the public key"| Backend

    style SE fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
    style Backend fill:#e3f2fd,stroke:#1565c0
```

---

The seven terms everything else uses are in the
[glossary](architecture/12-glossary.md).

---

## The one diagram to remember

Everything in this repo exists to keep the private key inside the green box.

```mermaid
flowchart TB
    subgraph Extractable["❌ Extractable — anything that reads the process gets the key"]
        direction LR
        JS["Key as a JS variable"]
        FILE["Key in a file"]
        RAM["Key in heap memory"]
    end

    subgraph Safe["✅ Non-extractable — there is no API that returns the key"]
        direction LR
        SB["Android StrongBox<br/><i>separate chip</i>"]
        TEE["Android TEE<br/><i>isolated CPU mode</i>"]
        SE["Apple Secure Enclave<br/><i>separate coprocessor</i>"]
    end

    Extractable -.->|"this plugin moves you<br/>from here…"| Safe

    style Safe fill:#e8f5e9,stroke:#2e7d32,stroke-width:3px
    style Extractable fill:#ffebee,stroke:#c62828,stroke-width:2px
```

The plugin reports which box you are in as `hardwareBacked: true | false`.
**It never guesses upward.** If it cannot prove you are in the green box, it
says `false` — see [Platforms](03-platforms.md).
