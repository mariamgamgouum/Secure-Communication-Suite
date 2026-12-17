// Builds the CSE461 final report in IEEE conference format (A4, two columns).
// Usage: node build.js <output.docx> <figure dir>
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, ImageRun, Table, TableRow, TableCell,
  AlignmentType, WidthType, BorderStyle, SectionType, TabStopType, VerticalAlign,
  LineRuleType, ShadingType, ExternalHyperlink,
} = require("docx");

const OUT = process.argv[2];
const FIG = process.argv[3];

// ---- IEEE A4 geometry (twips) ----------------------------------------------------
const PAGE_W = 11906, PAGE_H = 16838;
const M_TOP = 1077, M_BOTTOM = 2438, M_SIDE = 811; // 19 mm, 43 mm, 14.3 mm
const COL_GAP = 238;                                // 4.2 mm
const COL_W = Math.floor((PAGE_W - 2 * M_SIDE - COL_GAP) / 2);
const FONT = "Times New Roman";
const REPO = "https://github.com/mariamgamgouum/Secure-Communication-Suite";
const link = (size) => new ExternalHyperlink({ link: REPO, children: [new TextRun({ text: REPO, font: FONT, size, style: "Hyperlink" })] });
const MONO = "Courier New";

// ---- inline markup: **bold**, *italic*, `code`, ^sup^, ~sub~ ----------------------
function runs(text, base = {}) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|\^[^^]+\^|~[^~]+~)/g;
  let last = 0, m;
  const push = (t, extra = {}) => {
    if (!t) return;
    out.push(new TextRun({ text: t, font: FONT, size: base.size || 20, ...base, ...extra }));
  };
  while ((m = re.exec(text)) !== null) {
    push(text.slice(last, m.index));
    const tok = m[0];
    if (tok.startsWith("**")) push(tok.slice(2, -2), { bold: true });
    else if (tok.startsWith("`")) push(tok.slice(1, -1), { font: MONO, size: Math.round((base.size || 20) * 0.85) });
    else if (tok.startsWith("^")) push(tok.slice(1, -1), { superScript: true });
    else if (tok.startsWith("~")) push(tok.slice(1, -1), { subScript: true });
    else push(tok.slice(1, -1), { italics: true });
    last = m.index + tok.length;
  }
  push(text.slice(last));
  return out;
}

const body = (text, opts = {}) => new Paragraph({
  children: runs(text),
  alignment: AlignmentType.JUSTIFIED,
  indent: { firstLine: opts.noIndent ? 0 : 288 },
  spacing: { before: 0, after: opts.after ?? 0, line: 230, lineRule: LineRuleType.EXACT },
});

const ROMAN = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII"];
let h1n = 0, h2n = 0;
const h1 = (text, numbered = true) => {
  h2n = 0;
  const label = numbered ? `${ROMAN[h1n++]}. ${text}` : text;
  return new Paragraph({
    children: [new TextRun({ text: label, font: FONT, size: 20, smallCaps: true })],
    alignment: AlignmentType.CENTER, keepNext: true,
    spacing: { before: 200, after: 80 },
  });
};
const h2 = (text) => new Paragraph({
  children: [new TextRun({ text: `${String.fromCharCode(65 + h2n++)}. ${text}`, font: FONT, size: 20, italics: true })],
  keepNext: true, spacing: { before: 120, after: 60 },
});

// Numbered / bulleted list in IEEE style ("1)" with a hanging indent).
const list = (items, numbered = true) => items.map((t, i) => new Paragraph({
  children: [new TextRun({ text: numbered ? `${i + 1})\t` : "•\t", font: FONT, size: 20 }), ...runs(t)],
  alignment: AlignmentType.JUSTIFIED,
  indent: { left: 432, hanging: 288 },
  tabStops: [{ type: TabStopType.LEFT, position: 432 }],
  spacing: { before: 20, after: 20, line: 230, lineRule: LineRuleType.EXACT },
}));

// Display equation: centred, with the number at the right margin of the column.
let eqn = 0;
const equation = (text) => new Paragraph({
  children: [new TextRun({ text: "\t", font: FONT }), ...runs(text, { italics: false }),
             new TextRun({ text: `\t(${++eqn})`, font: FONT, size: 20 })],
  tabStops: [{ type: TabStopType.CENTER, position: Math.floor(COL_W / 2) },
             { type: TabStopType.RIGHT, position: COL_W }],
  spacing: { before: 80, after: 80 },
});

// ---- tables ------------------------------------------------------------------
let tabn = 0;
const border = { style: BorderStyle.SINGLE, size: 4, color: "000000" };
const borders = { top: border, bottom: border, left: border, right: border };
function table(caption, widths, rows) {
  const scale = COL_W / widths.reduce((a, b) => a + b, 0);
  const w = widths.map((x) => Math.floor(x * scale));
  w[w.length - 1] = COL_W - w.slice(0, -1).reduce((a, b) => a + b, 0);
  const label = new Paragraph({
    children: [new TextRun({ text: `TABLE ${ROMAN[tabn++]}`, font: FONT, size: 16, smallCaps: true })],
    alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 160, after: 0 },
  });
  const title = new Paragraph({
    children: [new TextRun({ text: caption, font: FONT, size: 16, smallCaps: true })],
    alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 0, after: 60 },
  });
  const tbl = new Table({
    width: { size: COL_W, type: WidthType.DXA },
    columnWidths: w,
    rows: rows.map((row, r) => new TableRow({
      tableHeader: r === 0, cantSplit: true,
      children: row.map((cell, c) => new TableCell({
        width: { size: w[c], type: WidthType.DXA },
        borders,
        verticalAlign: VerticalAlign.CENTER,
        shading: r === 0 ? { type: ShadingType.CLEAR, fill: "E7E6E6", color: "auto" } : undefined,
        margins: { top: 20, bottom: 20, left: 60, right: 60 },
        children: [new Paragraph({
          children: runs(cite(String(cell)), { size: 15, bold: r === 0 }),
          alignment: r === 0 ? AlignmentType.CENTER : AlignmentType.LEFT,
          spacing: { before: 0, after: 0 },
        })],
      })),
    })),
  });
  const after = new Paragraph({ children: [], spacing: { before: 0, after: 80 } });
  return [label, title, tbl, after];
}

const note = (text) => new Paragraph({
  children: runs(text, { size: 15 }), alignment: AlignmentType.LEFT, spacing: { before: 0, after: 120 },
});

// Full-width figure made of stacked screenshots, each with an (a), (b), ... label.
const TEXT_WIDTH = PAGE_W - 2 * M_SIDE;
function shotFigure(items, caption) {
  const out = [];
  items.forEach(([file, w, h, label], i) => {
    const maxPx = (TEXT_WIDTH / 1440) * 96 * 0.92;
    const scale = Math.min(1, maxPx / w) * 0.97;
    out.push(new Paragraph({
      children: [new ImageRun({ type: "png", data: fs.readFileSync(path.join(FIG, "shots", file)),
        transformation: { width: Math.round(w * scale), height: Math.round(h * scale) },
        altText: { title: label || caption, description: label || caption, name: file } })],
      alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 60, after: 0 },
    }));
    if (label) out.push(new Paragraph({
      children: runs(`(${String.fromCharCode(97 + i)}) ${label}`, { size: 16 }),
      alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 20, after: 40 },
    }));
  });
  out.push(new Paragraph({
    children: [new TextRun({ text: `Fig. ${++fign}.  `, font: FONT, size: 16 }), ...runs(caption, { size: 16 })],
    alignment: AlignmentType.CENTER, spacing: { before: 60, after: 200 },
  }));
  return out;
}

// The project question a subsection answers, quoted from the specification.
const Q = (phase, n, text) => new Paragraph({
  children: [new TextRun({ text: `Phase ${phase}, Question ${n}: `, font: FONT, size: 20, bold: true, italics: true }),
             new TextRun({ text, font: FONT, size: 20, bold: true, italics: true })],
  alignment: AlignmentType.LEFT, keepNext: true, spacing: { before: 20, after: 60 },
});

// ---- figures -----------------------------------------------------------------
let fign = 0;
function figure(file, pxW, pxH, caption) {
  const scale = (COL_W / 1440 * 96) / pxW;
  return [
    new Paragraph({
      children: [new ImageRun({
        type: "png", data: fs.readFileSync(path.join(FIG, file)),
        transformation: { width: Math.round(pxW * scale), height: Math.round(pxH * scale) },
        altText: { title: caption, description: caption, name: file },
      })],
      alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 120, after: 40 },
    }),
    new Paragraph({
      children: [new TextRun({ text: `Fig. ${++fign}.  `, font: FONT, size: 16 }), ...runs(caption, { size: 16 })],
      alignment: AlignmentType.JUSTIFIED, spacing: { before: 0, after: 160 },
    }),
  ];
}

// ---- references ----------------------------------------------------------------
const REFS = [
  ["stallings", "W. Stallings, *Cryptography and Network Security: Principles and Practice*, 8th ed. Hoboken, NJ, USA: Pearson, 2020."],
  ["des", "National Institute of Standards and Technology, “Data Encryption Standard (DES),” FIPS PUB 46-3, Oct. 1999."],
  ["eff", "Electronic Frontier Foundation, *Cracking DES: Secrets of Encryption Research, Wiretap Politics & Chip Design*. Sebastopol, CA, USA: O’Reilly, 1998."],
  ["aes", "National Institute of Standards and Technology, “Advanced Encryption Standard (AES),” FIPS PUB 197, Nov. 2001."],
  ["rijndael", "J. Daemen and V. Rijmen, *The Design of Rijndael: AES—The Advanced Encryption Standard*. Berlin, Germany: Springer, 2002."],
  ["gcm", "M. Dworkin, “Recommendation for block cipher modes of operation: Galois/Counter Mode (GCM) and GMAC,” NIST SP 800-38D, Nov. 2007."],
  ["mcgrew", "D. A. McGrew and J. Viega, “The security and performance of the Galois/Counter Mode (GCM) of operation,” in *Proc. INDOCRYPT 2004*, LNCS 3348, 2004, pp. 343–355."],
  ["vaudenay", "S. Vaudenay, “Security flaws induced by CBC padding—Applications to SSL, IPSEC, WTLS …,” in *Proc. EUROCRYPT 2002*, LNCS 2332, 2002, pp. 534–545."],
  ["dh", "W. Diffie and M. E. Hellman, “New directions in cryptography,” *IEEE Trans. Inf. Theory*, vol. IT-22, no. 6, pp. 644–654, Nov. 1976."],
  ["rsa", "R. L. Rivest, A. Shamir, and L. Adleman, “A method for obtaining digital signatures and public-key cryptosystems,” *Commun. ACM*, vol. 21, no. 2, pp. 120–126, Feb. 1978."],
  ["koblitz", "N. Koblitz, “Elliptic curve cryptosystems,” *Math. Comput.*, vol. 48, no. 177, pp. 203–209, 1987."],
  ["miller", "V. S. Miller, “Use of elliptic curves in cryptography,” in *Proc. CRYPTO ’85*, LNCS 218, 1986, pp. 417–426."],
  ["pkcs1", "K. Moriarty, B. Kaliski, J. Jonsson, and A. Rusch, “PKCS #1: RSA cryptography specifications version 2.2,” RFC 8017, Nov. 2016."],
  ["bleich", "D. Bleichenbacher, “Chosen ciphertext attacks against protocols based on the RSA encryption standard PKCS #1,” in *Proc. CRYPTO ’98*, LNCS 1462, 1998, pp. 1–12."],
  ["robot", "H. Böck, J. Somorovsky, and C. Young, “Return of Bleichenbacher’s oracle threat (ROBOT),” in *Proc. 27th USENIX Security Symp.*, 2018, pp. 817–849."],
  ["wiener", "M. J. Wiener, “Cryptanalysis of short RSA secret exponents,” *IEEE Trans. Inf. Theory*, vol. 36, no. 3, pp. 553–558, May 1990."],
  ["rabin", "M. O. Rabin, “Probabilistic algorithm for testing primality,” *J. Number Theory*, vol. 12, no. 1, pp. 128–138, 1980."],
  ["shs", "National Institute of Standards and Technology, “Secure Hash Standard (SHS),” FIPS PUB 180-4, Aug. 2015."],
  ["wang", "X. Wang and H. Yu, “How to break MD5 and other hash functions,” in *Proc. EUROCRYPT 2005*, LNCS 3494, 2005, pp. 19–35."],
  ["stevens", "M. Stevens *et al.*, “Short chosen-prefix collisions for MD5 and the creation of a rogue CA certificate,” in *Proc. CRYPTO 2009*, LNCS 5677, 2009, pp. 55–69."],
  ["rfc6151", "S. Turner and L. Chen, “Updated security considerations for the MD5 message-digest and the HMAC-MD5 algorithms,” RFC 6151, Mar. 2011."],
  ["sp80057", "E. Barker, “Recommendation for key management: Part 1—General,” NIST SP 800-57 Part 1 Rev. 5, May 2020."],
  ["scrypt", "C. Percival and S. Josefsson, “The scrypt password-based key derivation function,” RFC 7914, Aug. 2016."],
  ["argon2", "A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, “Argon2 memory-hard function for password hashing and proof-of-work applications,” RFC 9106, Sep. 2021."],
  ["hkdf", "H. Krawczyk and P. Eronen, “HMAC-based extract-and-expand key derivation function (HKDF),” RFC 5869, May 2010."],
  ["x509", "D. Cooper *et al.*, “Internet X.509 public key infrastructure certificate and certificate revocation list (CRL) profile,” RFC 5280, May 2008."],
  ["sp80063b", "P. A. Grassi *et al.*, “Digital identity guidelines: Authentication and lifecycle management,” NIST SP 800-63B, Jun. 2017."],
  ["tls12", "T. Dierks and E. Rescorla, “The Transport Layer Security (TLS) protocol version 1.2,” RFC 5246, Aug. 2008."],
  ["tls13", "E. Rescorla, “The Transport Layer Security (TLS) protocol version 1.3,” RFC 8446, Aug. 2018."],
  ["bellcore", "D. Boneh, R. A. DeMillo, and R. J. Lipton, “On the importance of checking cryptographic protocols for faults,” in *Proc. EUROCRYPT ’97*, LNCS 1233, 1997, pp. 37–51."],
  ["shor", "P. W. Shor, “Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer,” *SIAM J. Comput.*, vol. 26, no. 5, pp. 1484–1509, 1997."],
  ["pycryptodome", "PyCryptodome Developers, “PyCryptodome documentation.” [Online]. Available: https://www.pycryptodome.org"],
];
// IEEE numbers references in the order they are first cited.
const refText = Object.fromEntries(REFS);
const refNum = {};
const refOrder = [];
const cite = (s) => s.replace(/\{([a-z0-9,]+)\}/g, (_, keys) =>
  keys.split(",").map((k) => {
    if (!refText[k]) throw new Error("unknown ref " + k);
    if (!refNum[k]) { refOrder.push(k); refNum[k] = refOrder.length; }
    return `[${refNum[k]}]`;
  }).join(", "));
const P = (t, o) => body(cite(t), o);
const L = (items, n) => list(items.map(cite), n);

// =========================================================================
// Content
// =========================================================================
const front = [];
front.push(new Paragraph({
  children: [new TextRun({ text: "Secure Communication Suite: An Integrated Cryptography Application in Python", font: FONT, size: 48 })],
  alignment: AlignmentType.CENTER, spacing: { before: 0, after: 120 },
}));
front.push(new Paragraph({
  children: [new TextRun({ text: "CSE461: Cryptography and Security — Final Project Report, Fall 2026", font: FONT, size: 20, italics: true })],
  alignment: AlignmentType.CENTER, spacing: { before: 0, after: 60 },
}));
front.push(new Paragraph({
  children: [new TextRun({ text: "Source code: ", font: FONT, size: 20 }), link(20)],
  alignment: AlignmentType.CENTER, spacing: { before: 0, after: 200 },
}));

const AUTHORS = [
  ["Andrew Rami Rizk Bassily", "22P0187"],
  ["Saif El Din Wael Mohamed", "22P0191"],
  ["Omar Ahmed Abdelmohsen Dardir", "22P0218"],
  ["Mariam Ramy", "22P0219"],
  ["Mariam Gamgoum", "22P0172"],
  ["Mohamed Mohsen Zaima", "22P0147"],
];
const noBorder = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" };
const noBorders = { top: noBorder, bottom: noBorder, left: noBorder, right: noBorder };
const TEXT_W = PAGE_W - 2 * M_SIDE;
const AW = Math.floor(TEXT_W / 3);
const authorCell = ([name, id]) => new TableCell({
  width: { size: AW, type: WidthType.DXA }, borders: noBorders,
  margins: { top: 0, bottom: 120, left: 40, right: 40 },
  children: [
    new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: name, font: FONT, size: 22 })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: "Computer and Systems Eng. Dept.", font: FONT, size: 20, italics: true })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: "Faculty of Engineering", font: FONT, size: 20, italics: true })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: "Ain Shams University", font: FONT, size: 20, italics: true })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: "Cairo, Egypt", font: FONT, size: 20 })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: `ID: ${id}`, font: FONT, size: 20 })] }),
  ],
});
front.push(new Table({
  width: { size: AW * 3, type: WidthType.DXA }, columnWidths: [AW, AW, AW],
  borders: { ...noBorders, insideHorizontal: noBorder, insideVertical: noBorder },
  rows: [0, 3].map((i) => new TableRow({ children: AUTHORS.slice(i, i + 3).map(authorCell) })),
}));
front.push(new Paragraph({ children: [], spacing: { after: 120 } }));

const C = []; // two-column body

// ---- Abstract & index terms -------------------------------------------------------
C.push(new Paragraph({
  children: [
    new TextRun({ text: "Abstract", font: FONT, size: 18, bold: true, italics: true }),
    new TextRun({ text: "—", font: FONT, size: 18, bold: true }),
    ...runs(cite("This paper presents the design, implementation, integration and evaluation of the Secure Communication Suite, a Python application that combines six cryptographic modules to protect an internet service. Messages and files are encrypted with AES-256 in Galois/Counter Mode; a hand-written RSA-2048 implementation with PKCS #1 v1.5 framing provides key transport and digital signatures; SHA-256 provides integrity checks and key identifiers; a key management module generates keys, stores them in a password-protected keystore (scrypt + AES-GCM), manages their lifecycle and distributes them through signed key bundles; and a certificate-based authentication module, built on a small certificate authority and a challenge–response login, authenticates both users and the server. These modules are composed into a client–server messaging and file-sharing service whose handshake follows the structure of TLS and whose server cannot be used as a Bleichenbacher padding oracle. The suite was verified with 424 automated tests, including known-answer, interoperability (OpenSSL and PyCryptodome), integration and active-attacker tests, all of which pass. Measurements show that a full connection, handshake and login completes in 49 ms and AES-GCM encrypts at about 640 MB/s, while the educational RSA implementation is about 22 times slower than an optimized library for private-key operations."), { size: 18, bold: true }),
  ],
  alignment: AlignmentType.JUSTIFIED, indent: { firstLine: 202 }, spacing: { after: 120 },
}));
C.push(new Paragraph({
  children: [
    new TextRun({ text: "Index Terms", font: FONT, size: 18, bold: true, italics: true }),
    new TextRun({ text: "—AES-GCM, RSA, SHA-256, key management, public key infrastructure, certificate-based authentication, secure channel, applied cryptography.", font: FONT, size: 18, bold: true, italics: true }),
  ],
  alignment: AlignmentType.JUSTIFIED, indent: { firstLine: 202 }, spacing: { after: 120 },
}));

// ---- I. Introduction ------------------------------------------------------------
C.push(h1("Introduction"));
C.push(P("Almost every internet service must protect data while it travels across untrusted networks and while it rests on servers that may be stolen or compromised. In practice this protection comes from protocols such as TLS {tls13}, which combine a handful of primitives—a block cipher, a public key cryptosystem, a hash function, key derivation and certificates—into a single secure channel. Using such a protocol correctly requires understanding how the pieces fit together; many real attacks exploit the seams between correct primitives rather than the primitives themselves {bleich,robot,vaudenay}."));
C.push(P("The CSE461 project asks for a *Secure Communication Suite*: a Python application that implements block ciphers, public key cryptography, hashing, key management and authentication, and applies them to secure internet services, protecting data in transit and at rest. This report describes the suite our team built, the methodology we followed over four phases, and the evidence that the result is correct and secure."));
C.push(h2("Research Objectives"));
C.push(P("The project problem is to design one coherent system in which each cryptographic job is done once, correctly, and reused by every other part. We set the following objectives, each derived from a module or user story in the specification:", { after: 20 }));
C.push(...L([
  "**O1:** provide authenticated symmetric encryption (AES) for messages and files;",
  "**O2:** implement the RSA public key cryptosystem from first principles for key transport and signatures, and validate it against independent implementations;",
  "**O3:** provide SHA-256 hashing for integrity checks, file checksums and key identifiers;",
  "**O4:** generate, store, distribute, expire, revoke and rotate keys securely;",
  "**O5:** authenticate users and the server with certificates and proof of private-key possession;",
  "**O6:** apply the modules to secure a real network service against an active network attacker and against theft of the server’s disk;",
  "**O7:** verify the suite with automated tests, including attack scenarios, and measure its performance.",
]));
C.push(P("The remainder of the paper is organized as follows. Section II surveys the relevant literature and motivates our algorithm choices. Section III presents the methodology and the design produced in Phase 1. Sections IV and V describe the cryptographic modules (Phase 2) and the key management and authentication modules (Phase 3). Section VI explains the integration and how the suite secures an internet service, and Section VII reports the tests and results (Phase 4). Section VIII discusses limitations and Section IX concludes. Table I maps every question in the project specification to the section that answers it, and each question is also quoted at the start of its answer."));
C.push(...table("Project questions and where they are answered", [1.1, 3.4, 0.9], [
  ["Phase", "Question", "Section"],
  ["1", "Key components of the suite?", "III-C"],
  ["1", "Cryptographic techniques used?", "II, III-D"],
  ["1", "Main functions of each module?", "III-E"],
  ["2", "How does the block cipher module work?", "IV-A"],
  ["2", "Role of the public key cryptosystem module?", "IV-B"],
  ["2", "How does hashing ensure data integrity?", "IV-C"],
  ["3", "How are key distribution and storage secured?", "V-A–V-D"],
  ["3", "Which authentication mechanisms are implemented?", "V-E"],
  ["3", "How are user identities verified?", "V-F"],
  ["4", "How are the modules integrated?", "VI-A"],
  ["4", "What types of tests were conducted?", "VII"],
  ["4", "How does the suite secure internet services?", "VI-B, VI-C"],
]));

// ---- II. Literature survey -----------------------------------------------------------
C.push(h1("Literature Survey"));
C.push(h2("Symmetric Block Ciphers and Modes of Operation"));
C.push(P("The Data Encryption Standard (DES) {des} uses a 64-bit block and a 56-bit key. The key space is small enough that the EFF “Deep Crack” machine recovered a DES key by exhaustive search in 1998 {eff}, and Triple DES only partly repairs this at three times the cost while keeping the 64-bit block. The Advanced Encryption Standard {aes}, based on Rijndael {rijndael}, replaced DES in 2001. AES is a substitution–permutation network with a 128-bit block and 128-, 192- or 256-bit keys (10, 12 or 14 rounds); no attack substantially faster than brute force is known against the full cipher, and modern processors accelerate it in hardware {stallings}."));
C.push(P("A block cipher alone encrypts only one block; a mode of operation determines its security on real data. ECB leaks patterns, and CBC needs a separate MAC and has suffered padding-oracle attacks when the padding check is observable {vaudenay}. Galois/Counter Mode (GCM) {gcm,mcgrew} combines counter-mode encryption with the GHASH authenticator, giving *authenticated encryption with associated data* (AEAD): any change to the ciphertext, tag, nonce or associated data is detected. Its main requirement is that a nonce is never reused under one key; NIST recommends 96-bit nonces {gcm}. GCM is the mode used by TLS 1.2 and 1.3 {tls12,tls13}."));
C.push(h2("Public Key Cryptosystems"));
C.push(P("Public key cryptography, introduced by Diffie and Hellman {dh}, removes the need to share a secret in advance. RSA {rsa} bases its security on the difficulty of factoring the modulus n = pq. Elliptic curve cryptography {koblitz,miller} reaches the same security with much smaller keys: NIST rates 2048-bit RSA at about 112 bits of security and 3072-bit RSA or a 256-bit curve at 128 bits {sp80057}. Both are broken by Shor’s algorithm on a large quantum computer {shor}."));
C.push(P("*Textbook* RSA is deterministic and malleable, so real systems add a randomized framing (padding). PKCS #1 defines the older v1.5 framing and OAEP/PSS {pkcs1}. Bleichenbacher showed that v1.5 encryption leaks the plaintext to an attacker who can learn, over about a million queries, whether chosen ciphertexts are correctly padded {bleich}; the ROBOT study found this flaw still exploitable on major sites twenty years later {robot}. TLS 1.2 mitigates it with *implicit rejection*—on a padding error the server continues with a random premaster secret instead of reporting an error {tls12}—and TLS 1.3 removed RSA key transport altogether {tls13}. Key generation also has pitfalls: a small private exponent is broken by Wiener’s attack {wiener}, primes must be tested reliably, e.g. with the Miller–Rabin test {rabin}, and the CRT optimization leaks a factor if a fault occurs {bellcore}."));
C.push(h2("Cryptographic Hash Functions"));
C.push(P("A cryptographic hash must resist preimages, second preimages and collisions. SHA-256 {shs} is a Merkle–Damgård construction with a 256-bit output, so collisions cost about 2^128^ work. MD5 produces only 128 bits and is practically broken: collisions are found in seconds {wang}, and chosen-prefix collisions were used to create a rogue certificate authority {stevens}; RFC 6151 forbids it where collision resistance matters {rfc6151}. A plain hash also proves nothing about *who* produced it, because an attacker who changes a message can recompute its digest; integrity in transit therefore needs a keyed construction such as HMAC or an AEAD tag {stallings}."));
C.push(h2("Key Management and Password-Based Key Derivation"));
C.push(P("NIST SP 800-57 {sp80057} describes the key lifecycle—generation, distribution, storage, use, expiry, revocation and destruction—and the minimum key sizes we follow. Keys protected by a password are only as strong as the key derivation function: PBKDF2 is merely slow, while scrypt {scrypt} and Argon2 {argon2} are also *memory-hard*, which raises the cost of GPU and ASIC guessing. When two parties already share a secret, HKDF {hkdf} derives independent session keys from it."));
C.push(h2("Authentication and Public Key Infrastructure"));
C.push(P("Password authentication requires the server to store a verifier that can be stolen and attacked offline, and users can be tricked into typing passwords into a fake site {sp80063b}. Certificate-based authentication instead binds an identity to a public key through a signature from a trusted certificate authority, as in X.509 {x509}; a user proves identity by signing a fresh challenge, so no reusable secret crosses the network. Certificates carry a validity period and can be revoked through revocation lists {x509}."));
C.push(h2("Securing Internet Services"));
C.push(P("TLS {tls12,tls13} illustrates the standard decomposition that we follow: a handshake authenticates the server with a certificate and establishes fresh keys, optional client authentication proves possession of a private key, and a record layer protects every message with an AEAD cipher and implicit sequence numbers to stop tampering, replay and reordering."));
C.push(h2("Summary of Algorithm Choices"));
C.push(P("Table II summarizes the alternatives allowed by the specification and the choices made on the basis of this survey.", { after: 0 }));
C.push(...table("Design alternatives and choices", [1.1, 1.5, 2.3], [
  ["Function", "Alternatives", "Choice and reason"],
  ["Block cipher", "DES, AES", "AES-256-GCM: secure key size, AEAD, used by TLS"],
  ["Public key", "RSA, ECC", "RSA-2048, hand-written to study the algorithm; ≈112-bit security"],
  ["Hashing", "MD5, SHA-256", "SHA-256: MD5 collisions are practical"],
  ["Password KDF", "PBKDF2, scrypt, Argon2", "scrypt (N = 2^17^, r = 8, p = 1): memory-hard, in PyCryptodome"],
  ["Authentication", "Password, certificate", "Certificates: no server-side secrets, also authenticate the server"],
  ["Session keys", "Static, derived", "Fresh per connection: RSA key transport + HKDF-SHA256"],
]));

// ---- III. Methodology and design -------------------------------------------------------
C.push(h1("Methodology and System Design"));
C.push(h2("Development Process"));
C.push(P("The work followed the four phases of the specification: design and planning; the block cipher, public key and hashing modules; key management and authentication; and integration and testing. Each phase ended with working, tested code and a written answer to its questions."));
C.push(new Paragraph({ children: [...runs("All code lives in one Git repository on GitHub ("), link(20), ...runs(cite("). A `development` branch integrates the work; every sub-task is developed on its own feature branch (for example `feature/sha256-integrity` or `feature/rsa-public-key`) and merged through a pull request that another team member reviews. Nine pull requests had been reviewed and merged into `development` before the integration phase. Every module is delivered together with its unit tests and a developer guide, and the test suite is run with pytest before each merge. Table III lists each member’s main responsibility."))], alignment: AlignmentType.JUSTIFIED, indent: { firstLine: 288 }, spacing: { before: 0, after: 0, line: 230, lineRule: LineRuleType.EXACT } }));
C.push(...table("Team members and responsibilities", [2.0, 0.85, 2.6], [
  ["Member", "ID", "Main responsibility"],
  ["Mohamed Mohsen Zaima", "22P0147", "Block cipher module (AES-GCM) and its test vectors"],
  ["Omar Ahmed Abdelmohsen Dardir", "22P0218", "Public key module: hand-written RSA, tests, demo"],
  ["Andrew Rami Rizk Bassily", "22P0187", "Hashing (SHA-256); key generation and keystore; integration, CLI and integration tests"],
  ["Saif El Din Wael Mohamed", "22P0191", "Key distribution and key lifecycle"],
  ["Mariam Gamgoum", "22P0172", "Certificate-based authentication; repository set-up"],
  ["Mariam Ramy", "22P0219", "Internet services security: channel, handshake, server, client"],
]));
C.push(h2("Requirements"));
C.push(P("The functional requirements come from the six user stories of the specification: a user must be able to (US1) encrypt messages with a block cipher, (US2) share keys with a partner using public key cryptography, (US3) verify the integrity of received data, (US4) manage keys securely, (US5) authenticate to the system and (US6) secure an internet service. Non-functional requirements were: use vetted implementations for AES and SHA-256 {pycryptodome}; store every private or secret key encrypted; use standard key formats (PKCS #8 and SubjectPublicKeyInfo PEM) {pkcs1}; never take passwords on the command line; fail closed with clear errors; and run on Windows and Linux with Python 3.10 or later."));
C.push(h2("Key Components and Architecture"));
C.push(Q(1, 1, "What are the key components of the Secure Communication Suite?"));
C.push(P("The suite is one Python package, `securecomm`, with one subpackage per specification module (Fig. 1). Three *primitive* modules—block cipher, public key and hashing—sit at the bottom. The authentication and key management modules build on them, the internet services module builds on all five, and a command-line interface exposes every function. Shared constants (key sizes, GCM nonce and tag lengths, default address) are defined once in `securecomm.config`. A strict rule guided the design: each cryptographic job is implemented in exactly one module and called from everywhere else."));
C.push(...figure("fig1_architecture.png", 1375, 1075, "Layered architecture of the Secure Communication Suite. Arrows point from a module to the modules it uses."));
C.push(h2("Cryptographic Techniques"));
C.push(Q(1, 2, "What cryptographic techniques will be used in the project?"));
C.push(P("The suite uses AES-256-GCM for confidentiality and integrity of data, RSA-2048 with PKCS #1 v1.5 framing for key transport and signatures, SHA-256 for hashing, scrypt for password-based key derivation, HKDF-SHA256 for session keys, and X.509-style certificates with challenge–response for authentication. Randomness always comes from the operating system’s cryptographically secure generator."));
C.push(h2("Main Functions of Each Module"));
C.push(Q(1, 3, "What are the main functions of each module in the suite?"));
C.push(...table("Modules and their main functions", [1.2, 3.6], [
  ["Module", "Main functions"],
  ["block_cipher", "`encrypt`, `decrypt` (messages); `encrypt_file`, `decrypt_file` (streamed, atomic)"],
  ["public_key", "`generate_keypair`, `encrypt`, `decrypt`, `sign`, `verify`; number-theory helpers"],
  ["hashing", "`sha256`, `hash_file`, `verify_integrity` (constant time), `fingerprint`"],
  ["key_management", "`generate_aes_key`, `generate_rsa_keypair`, `derive_key`; `KeyStore`; expiry, revocation, rotation; session-key wrapping and signed key bundles"],
  ["authentication", "`CertificateAuthority`, `Certificate`, `verify_certificate`, `Authenticator` (challenge–response), `sign_challenge`"],
  ["network", "framing, `SecureChannel`, handshake, `SecureStorage`, `SecureServer`, `SecureClient`, demo PKI"],
  ["cli", "`securecomm` commands for every module"],
]));

// ---- IV. Cryptographic modules ----------------------------------------------------------
C.push(h1("Cryptographic Modules"));
C.push(h2("Block Cipher Module"));
C.push(Q(2, 1, "How does the block cipher module work?"));
C.push(P("The block cipher module provides AES in GCM mode using PyCryptodome {pycryptodome}, which also uses the processor’s AES instructions. Keys are 256 bits and come from the operating system’s random generator. To encrypt, `encrypt(key, plaintext, aad)` draws a fresh random 96-bit nonce, runs GCM, and returns the nonce, the ciphertext (the same length as the plaintext) and a 128-bit tag, so every output is 28 bytes longer than its input. Encrypting the same message twice therefore gives different outputs."));
C.push(P("Decryption recomputes the tag and releases plaintext only if it matches. A wrong key, a single modified bit anywhere in the output, a truncated input or different associated data all raise an error, and no plaintext is returned. The associated data (AAD) is authenticated but not encrypted; the suite uses it to bind ciphertext to its context—a file’s name, or a network message’s direction and sequence number—so that a valid ciphertext moved to another context is rejected. Files are processed in 64 KiB chunks so memory use does not grow with file size; the decrypted output goes to a temporary file that replaces the destination only after the tag has been verified, so a failed decryption never leaves unauthenticated plaintext on disk."));
C.push(P("Nonce reuse would be catastrophic for GCM, so nonces are random and every network session uses a fresh key; with 96-bit random nonces the probability of a repeat is negligible for far more messages than one session sends {gcm}."));
C.push(h2("Public Key Cryptosystem Module"));
C.push(Q(2, 2, "What is the role of the public key cryptosystem module?"));
C.push(P("The public key module plays two roles. For *confidentiality*, it encrypts small secrets—AES session keys—so that only the holder of a private key can recover them; whole messages are never encrypted with RSA (at most 245 bytes fit in a 2048-bit block), so the suite uses hybrid encryption as TLS does. For *authenticity*, it signs and verifies data: certificates, login challenges, key bundles and transferred session keys."));
C.push(P("All of the RSA mathematics is written by hand. Key generation picks random odd candidates of the required size with the two top bits set, removes most composites by trial division by primes below 30 000, and applies 40 Miller–Rabin rounds {rabin}, bounding the error probability by 2^−80^. It rejects prime pairs that are too close (|p − q| ≤ 2^k/2−100^, which would allow Fermat factoring), sets e = 65537, computes d = e^−1^ mod λ(n) with the extended Euclidean algorithm and rejects any d below 2^k/2^ (Wiener’s attack {wiener}). The core operations are"));
C.push(equation("c = m^e^ mod n,  m = c^d^ mod n"));
C.push(equation("s = EM(M)^d^ mod n"));
C.push(P("where modular exponentiation uses square-and-multiply and private operations use the Chinese remainder theorem, which is about four times faster. Before encryption the message is framed as 00 02 || PS || 00 || m, where PS is at least eight random non-zero bytes (PKCS #1 v1.5 {pkcs1}); this makes encryption randomized and lets wrong keys be detected. Signatures use (2), where EM(M) = 00 01 || FF…FF || 00 || DI || SHA-256(M) and DI is the DigestInfo prefix that names SHA-256. Verification rebuilds the expected block and compares it whole in constant time rather than parsing the decrypted one, which avoids the classic signature-forgery parsing bugs. Keys are stored as PKCS #8 and SubjectPublicKeyInfo PEM so that other tools can read them."));
C.push(h2("Hashing Module"));
C.push(Q(2, 3, "How does the hashing module ensure data integrity?"));
C.push(P("The hashing module wraps SHA-256 {shs}. `sha256` hashes bytes, `hash_file` hashes a file in 64 KiB chunks with the same result as hashing it whole, `verify_integrity` recomputes a digest and compares it with `hmac.compare_digest`, whose running time does not reveal how many leading bytes matched, and `fingerprint` names keys by the digest of their public part."));
C.push(P("The module ensures integrity because SHA-256 is preimage-, second-preimage- and collision-resistant: a single changed bit yields an unrelated digest, and no one can construct a different file with the same digest. In the suite, the server returns the SHA-256 of every uploaded and downloaded file and the client verifies it, keys are identified by fingerprints that users can compare by phone, and SHA-256 underlies every RSA signature and the HKDF key derivation. Because a plain hash can be recomputed by an attacker, integrity *in transit* additionally relies on the keyed GCM tag of every message. SHA-256 was chosen over MD5 because of the collision attacks surveyed in Section II-C {wang,stevens}."));

// ---- V. Key management and authentication --------------------------------------------------
C.push(h1("Key Management and Authentication"));
C.push(Q(3, 1, "How does the key management module secure key distribution and storage? (Answered in Subsections A\u2013D.)"));
C.push(h2("Key Generation"));
C.push(P("AES keys are 128, 192 or 256 random bits (256 by default) from the operating system’s generator; Python’s non-cryptographic `random` module is never used. RSA key pairs come from the hand-written generator of Section IV-B, which is the only RSA key generator in the suite; key sizes below 2048 bits are refused {sp80057}."));
C.push(h2("Secure Key Storage"));
C.push(P("Keys are stored in an encrypted keystore file. When it is opened, the master password is stretched with scrypt (N = 2^17^, r = 8, p = 1, a 16-byte random salt), which needs about 128 MiB of memory and 0.2 s per attempt, so offline guessing is expensive {scrypt}. Every key is then encrypted separately with AES-256-GCM under the derived key, with a fresh nonce on every write, and its metadata (type, creation and expiry times, status, label) is used as associated data. Editing the file—for example to mark a revoked key as active again, or to move an entry to another identifier—therefore breaks the tag and is detected. A sealed check value detects a wrong password immediately, writes are atomic, and no key is ever written to disk in plaintext. Keys are identified by the SHA-256 fingerprint of their public part, so a private key and its public key share one identifier."));
C.push(h2("Key Lifecycle"));
C.push(P("Each key is *active*, *rotated* or *revoked* and may have an expiry time {sp80057}. Revocation is permanent. Rotation generates a replacement of the same type and size, carries over the lifetime and links the old key to the new one. Before any use the lifecycle rules refuse revoked and expired keys; a rotated key may still decrypt or verify old data but never protect new data."));
C.push(h2("Secure Key Distribution"));
C.push(P("A public key is shared as a signed *key bundle*: canonical JSON containing the owner, the key, its fingerprint, creation and expiry times, signed with the owner’s private key and prefixed with a context string so that the signature cannot be reused elsewhere. A self-signed bundle only proves possession of the private key, so on import the recipient must also tie it to a person: either by comparing the fingerprint read out over another channel, or—in the integrated suite—by checking that it matches the owner’s CA-signed, unrevoked certificate. A bundle that is edited, expired, contains a private key or names the wrong owner is refused."));
C.push(P("Session keys are distributed by key transport: the sender generates a fresh AES-256 key and encrypts it with the recipient’s RSA public key, so only the recipient can unwrap it. The command-line tools also sign the wrapped key with the sender’s identity key, so the recipient knows who sent it, and check that it was addressed to them. After the exchange both users hold the same session key in their keystores and can encrypt files for each other, which fulfils user story US2."));
C.push(h2("Authentication Mechanisms"));
C.push(Q(3, 2, "What authentication mechanisms are implemented in the authentication module?"));
C.push(P("The authentication module implements certificate-based authentication with four mechanisms. *(i)* A certificate authority holds an RSA-2048 key; its public key is distributed to every party in advance, and its private key is kept in a keystore. *(ii)* Certificates bind a subject name to a public key and carry a random 128-bit serial number, the issuer, a validity period and the CA’s signature over a canonical encoding of all other fields. *(iii)* Login uses challenge–response: the server sends 32 fresh random bytes and the user signs them, prefixed with a fixed context string, with the private key that matches the certificate; the private key never leaves the user’s machine. *(iv)* Certificates expire and can be revoked by serial number, and the lifecycle rules refuse expired or revoked private keys. The same certificates authenticate the *server* to the client during the handshake, so authentication is mutual. Compared with passwords, the server stores no secret per user, nothing reusable crosses the network, and a fake server cannot obtain anything useful from a user {sp80063b}; passwords are still used, but only locally to unlock each user’s keystore."));
C.push(h2("Verification of User Identities"));
C.push(Q(3, 3, "How does the authentication module verify user identities?"));
C.push(P("The server accepts a user only if two checks pass. First, the certificate must be genuine and valid: it must parse, name the trusted CA as issuer, carry a valid CA signature (so any edited field or a certificate from another CA is rejected), be within its validity period and not be revoked. Second, the user must prove possession of the private key: the challenge must be one the server issued, is removed on first use so it cannot be replayed, must be less than 60 seconds old (measured with a monotonic clock), and the signature over the prefixed challenge must verify with the public key *inside the certificate*. Only then is the user’s identity taken to be the certificate’s subject; the server never trusts a name supplied by the client."));

// ---- VI. Integration ---------------------------------------------------------------------------
C.push(h1("Integration and Internet Services Security"));
C.push(h2("Module Integration"));
C.push(Q(4, 1, "How are the different modules integrated into the Secure Communication Suite?"));
C.push(P("Integration combined the separately developed modules into one package and removed duplication so that each cryptographic job is done once (Table V). Three separate RSA key generators were reduced to the hand-written one; the authentication module and the handshake, which had used a library’s RSA, now use the suite’s public key module; the network code, originally a stand-alone folder with its own AES, PBKDF2 and hashing calls, became the `securecomm.network` package and calls the block cipher, key derivation and hashing modules; all private keys moved into keystores so the lifecycle rules apply to them; and a single `securecomm` command exposes every module. A full session therefore passes through every module: the client unlocks its key (key management), checks the server certificate (authentication, public key, hashing), wraps a session secret (public key), logs in (authentication) and exchanges AES-GCM messages (block cipher)."));
C.push(...table("Where each cryptographic job is implemented and used", [1.15, 1.25, 2.6], [
  ["Job", "Implemented in", "Used by"],
  ["AES-256-GCM", "block_cipher", "Secure channel, server storage, keystore entries, file encryption"],
  ["RSA keys, encryption, signatures", "public_key", "Key generation, handshake, certificates, login, key bundles"],
  ["SHA-256", "hashing", "Signatures, key IDs, file checksums, HKDF"],
  ["Password → key", "key_management", "Keystores, server storage key, file encryption"],
  ["Key storage, lifecycle", "key_management", "PKI identities, CLI, key sharing"],
  ["Identity", "authentication", "Server certificate in handshake, user login"],
]));
C.push(h2("Secure Service Protocol"));
C.push(P("The internet service is a multi-threaded TCP server offering chat, file upload, listing and download to authenticated users. Each connection runs the protocol of Fig. 2. In the handshake the server sends its certificate and 32 random bytes; the client verifies the certificate and that it was issued to the expected server name, then encrypts a random 32-byte secret with the server’s public key and sends it with its own random value. Both sides derive the session key"));
C.push(equation("K = HKDF-SHA256(secret, r~client~ || r~server~)"));
C.push(P("so every connection gets a fresh key and a replayed key exchange yields a different, useless key {hkdf}. If the RSA padding of the wrapped secret is invalid, the server does not report it: it continues with a random secret, exactly as TLS 1.2 does {tls12}. The client’s first message then fails authentication like any other wrong key, so the server cannot serve as a Bleichenbacher oracle {bleich,robot}."));
C.push(...figure("fig2_protocol.png", 1375, 1250, "Connection protocol. Black arrows are plain handshake frames; blue arrows are AES-256-GCM frames under the session key K."));
C.push(P("After the handshake, every message is a JSON object encrypted with the block cipher module under K. A frame is seq || nonce || ciphertext || tag, where the 8-byte sequence number is sent in clear but, together with a direction byte, forms the GCM associated data. The receiver accepts only the next expected sequence number, so tampered, replayed, reordered, dropped or reflected frames are rejected, and any such error closes the connection. Login (Section V-F) runs inside this channel. Uploaded files are stored encrypted with AES-256-GCM under a key that scrypt derives from a storage password, bound to their file name as associated data."));
C.push(h2("How the Suite Secures Internet Services"));
C.push(Q(4, 3, "How does the suite secure internet services? (Answered here and in Subsection B.)"));
C.push(P("Table VI lists the threats to the service and the mechanism that stops each one. Together they protect the confidentiality, integrity and authenticity of data in transit and the confidentiality and integrity of data at rest, and they authenticate both ends of every connection."));
C.push(...table("Threats to the service and countermeasures", [1.6, 3.2], [
  ["Threat", "Countermeasure"],
  ["Eavesdropping", "AES-256-GCM under a fresh per-connection key"],
  ["Fake server / man in the middle", "CA-signed server certificate, subject checked"],
  ["Stolen or forged user certificate", "CA signature; signed challenge needs the private key"],
  ["Revoked or expired user", "Revocation list, validity period, lifecycle rules"],
  ["Tampering in transit", "GCM tag on every frame"],
  ["Replay, reordering, reflection", "Authenticated sequence numbers and direction; one-time challenges; fresh session keys"],
  ["Padding-oracle attack", "Implicit rejection in the handshake"],
  ["Theft of the server’s disk", "Files encrypted under a scrypt-derived key; private keys in keystores"],
  ["File swapping or corruption", "File name as AAD; SHA-256 checked by the client"],
  ["Malformed input", "10 MB frame limit; path-traversal-safe file names"],
]));

// ---- VII. Testing and results -----------------------------------------------------------------
C.push(h1("Testing and Results"));
C.push(Q(4, 2, "What types of tests were conducted on the suite? (Answered in Subsections A\u2013D.)"));
C.push(h2("Test Strategy"));
C.push(P("Testing combined several complementary types, summarized in Table VII. Because the RSA mathematics is hand-written, most of its tests compare it with an *independent* implementation rather than with itself."));
C.push(...table("Types of tests conducted", [1.25, 3.55], [
  ["Type", "Examples"],
  ["Unit", "Every public function: normal cases, edge cases, invalid input"],
  ["Known-answer", "NIST SHA-256 vectors {shs}; published AES-GCM vectors {mcgrew}; textbook RSA examples"],
  ["Interoperability", "Our RSA signatures and ciphertexts verified and decrypted by PyCryptodome and OpenSSL, and the reverse"],
  ["Tamper and negative", "Every modified byte and truncation of AES-GCM data; edited keystores, certificates, bundles; wrong keys and passwords"],
  ["Lifecycle", "Expired, revoked and rotated keys refused or restricted"],
  ["Integration", "Cross-module checks, PKI with keystores, CLI commands, key sharing between users"],
  ["End-to-end", "Real TCP sessions: login, chat, upload, download, several users"],
  ["Security (attack)", "Rogue-CA man in the middle, stolen certificate, replayed key exchange and login, forged, truncated, oversized and reflected frames, padding-oracle probe"],
  ["Concurrency", "Eight threads sharing one RSA key; concurrent clients"],
]));
C.push(h2("Test Suite and Results"));
C.push(P(`The test suite contains 424 tests (Table VIII). It was run on an Intel Core i7-10750H (2.6 GHz) with 32 GB of RAM under Windows 11, Python 3.12.10 and PyCryptodome 4.7.0, with OpenSSL available for the interoperability tests. All 424 tests passed and none were skipped; the run took about 65 s, most of it pure-Python RSA key generation and scrypt.`.replace(/`/g, "")));
C.push(...table("Test files and results", [2.6, 0.8, 0.9], [
  ["Test file", "Tests", "Result"],
  ["unit/test_hashing", "23", "Pass"],
  ["unit/test_block_cipher", "46", "Pass"],
  ["unit/test_public_key", "151", "Pass"],
  ["unit/test_key_management", "44", "Pass"],
  ["unit/test_key_lifecycle", "27", "Pass"],
  ["unit/test_key_distribution", "46", "Pass"],
  ["unit/test_authentication", "19", "Pass"],
  ["unit/test_imports", "13", "Pass"],
  ["integration/test_iss", "20", "Pass"],
  ["integration/test_suite_integration", "16", "Pass"],
  ["integration/test_key_sharing_cli", "12", "Pass"],
  ["security/test_attacks", "7", "Pass"],
  ["**Total**", "**424**", "**424 passed**"],
]));
C.push(P("The suite was also exercised by hand through the command line: a CA and certificates were created for two users, one of them was revoked, the server was started and the other user logged in, chatted, uploaded, listed and downloaded a file with its hash verified. The revoked user was refused at login, and the file stored on the server was ciphertext. Screenshots of the server and of two users sharing a key and exchanging an encrypted message are given in the Appendix (Figs. 3–5)."));
C.push(h2("Performance"));
C.push(P("Table IX reports median timings on the same machine. AES-GCM and SHA-256 come from optimized C code and run at hundreds of megabytes per second, so the symmetric part of the suite is never the bottleneck. RSA public-key operations (encryption and verification) are cheap because e = 65537 needs only 17 multiplications. Private-key operations in our hand-written implementation take about 23 ms, roughly 22 times slower than PyCryptodome, and key generation is about three times slower with a wide spread (0.49–1.63 s for RSA-2048) because the number of candidates tested before a prime is found is random. Our signatures are byte-for-byte identical to PyCryptodome’s, which confirms that the hand-written code is correct."));
C.push(...table("Measured performance (median)", [2.4, 1.2, 1.2], [
  ["Operation", "Suite", "Reference"],
  ["AES-256-GCM encrypt / decrypt, 16 MiB", "641 / 905 MB/s", "—"],
  ["SHA-256, 16 MiB", "221 MB/s", "—"],
  ["RSA-2048 key generation", "0.78 s", "0.23 s"],
  ["RSA-3072 key generation", "3.64 s", "1.06 s"],
  ["RSA-2048 encrypt / verify", "0.37 ms", "0.10 ms"],
  ["RSA-2048 decrypt / sign", "23 ms", "1.1 ms"],
  ["scrypt key derivation (N = 2^17^)", "208 ms", "—"],
  ["Connect + handshake + login", "49 ms", "—"],
  ["Chat round trip (established session)", "0.45 ms", "—"],
  ["Upload / download 1 MiB", "33 / 33 ms", "—"],
]));
C.push(note("Suite: this project’s code. Reference: the same operation with PyCryptodome’s optimized RSA."));
C.push(P("A complete connection costs 49 ms, almost all of it the two private-key operations (the server unwrapping the secret and the client signing the challenge); once connected, a request takes under half a millisecond. The 208 ms cost of scrypt is deliberate: it is negligible when a user unlocks a keystore, but an attacker testing a million candidate passwords would need about 58 hours of computation per core, compared with seconds for a single fast hash."));

// ---- VIII. Discussion ------------------------------------------------------------------------
C.push(h1("Discussion and Limitations"));
C.push(P("Writing RSA by hand served the learning goals of the course and passed every interoperability test, but it is weaker than a vetted library: its operations are not constant-time and use no blinding, so a local attacker who times many private-key operations could learn about the key, and it does not re-check CRT results against fault attacks {bellcore}. PKCS #1 v1.5 encryption is open to Bleichenbacher’s attack in principle; the suite neutralizes it with implicit rejection, but OAEP would remove it at the source {pkcs1}."));
C.push(P("The handshake uses RSA key transport and therefore has no forward secrecy: an attacker who records traffic and later steals the server’s private key can recover past session keys. An ephemeral Diffie–Hellman exchange, as in TLS 1.3, would fix this {tls13}. Certificates use a compact JSON format rather than X.509, there is a single CA whose key is kept on the same machine in the demonstration, and revocation is a local list read when the server starts. Messages are protected between each client and the server, but the server can read them; the key-sharing commands provide end-to-end protection for files exchanged between users. Finally, Python cannot reliably erase keys from memory, and RSA itself would fall to a large quantum computer {shor}."));

// ---- IX. Conclusion -------------------------------------------------------------------------
C.push(h1("Conclusion and Future Work"));
C.push(P("We built and evaluated a Secure Communication Suite in which AES-256-GCM, a hand-written RSA cryptosystem, SHA-256, a key management module and certificate-based authentication are integrated into a secure client–server service. Every objective was met: messages and files are encrypted and authenticated (O1); RSA was implemented from first principles and matches independent implementations (O2); SHA-256 secures checksums, identifiers and signatures (O3); keys are generated, stored encrypted, distributed with signed bundles and managed through their lifecycle (O4); users and the server authenticate with certificates and proof of possession (O5); the service resists the attacks of Table VI (O6); and 424 automated tests pass, with measured performance suitable for interactive use (O7)."));
C.push(P("Future work includes an ephemeral (EC)DH handshake for forward secrecy, OAEP and PSS framing, X.509 certificates with online revocation checking, end-to-end encrypted messaging between users, a graphical client, and a hybrid post-quantum key exchange."));

const A = []; // single-column appendix
A.push(h1("Appendix: Command-Line Demonstration", false));
A.push(P("The screenshots below were taken while running the integrated suite from PowerShell on Windows 11 after `securecomm pki init alice bob` had created the certificate authority and the users’ keystores. Passphrases are read without echo, so they do not appear. Fig. 3 shows the secure server starting. Fig. 4 shows user story US2: alice and bob exchange signed public-key bundles, each checked against the owner’s CA certificate, and alice sends bob a new AES-256 session key wrapped with his public key and signed with hers; both keystores then hold the key with the same identifier. Fig. 5 shows alice encrypting a message with that key and bob decrypting it.".replace(/`/g, "")));
A.push(...shotFigure([["s1.png", 836, 118, null]], "The secure server unlocks its private key and storage key, then listens on 127.0.0.1:5000."));
A.push(...shotFigure([
  ["s2.png", 831, 126, "alice exports her public key as a signed bundle and reads out its fingerprint"],
  ["s3.png", 835, 125, "bob does the same"],
  ["s4.png", 832, 107, "bob imports alice\u2019s key; it matches alice\u2019s CA-signed certificate"],
  ["s5.png", 837, 108, "alice imports bob\u2019s key"],
  ["s6.png", 837, 103, "alice creates an AES-256 session key, wraps it for bob and signs the file"],
  ["s7.png", 832, 110, "bob verifies alice\u2019s signature and unwraps the same session key (same identifier)"],
], "Sharing a session key with a communication partner (key distribution, public key and authentication modules)."));
A.push(...shotFigure([
  ["s10.png", 825, 45, "the message to send"],
  ["s8.png", 828, 105, "alice encrypts it with AES-256-GCM under the shared session key"],
  ["s9.png", 833, 85, "bob decrypts it with the same key from his own keystore"],
], "Encrypting a message for a partner with the shared session key (block cipher module)."));

const C2 = []; // acknowledgment and references, two columns
C2.push(h1("Acknowledgment", false));
C2.push(P("The authors thank Prof. Ayman Bahaa Eldin and Dr. Islam Tharwat Abdel Halim for their guidance throughout the CSE461 course and project."));

C2.push(h1("References", false));
const unused = REFS.map(([k]) => k).filter((k) => !refNum[k]);
if (unused.length) throw new Error("uncited references: " + unused.join(", "));
refOrder.forEach((key, i) => {
  const text = refText[key];
  C2.push(new Paragraph({
    children: [new TextRun({ text: `[${i + 1}]\t`, font: FONT, size: 16 }), ...runs(text, { size: 16 })],
    alignment: AlignmentType.JUSTIFIED,
    indent: { left: 432, hanging: 432 },
    tabStops: [{ type: TabStopType.LEFT, position: 432 }],
    spacing: { before: 0, after: 30 },
  }));
});

// =========================================================================
const page = { size: { width: PAGE_W, height: PAGE_H },
  margin: { top: M_TOP, bottom: M_BOTTOM, left: M_SIDE, right: M_SIDE, header: 708, footer: 708 } };
const doc = new Document({
  creator: "CSE461 Secure Communication Suite team",
  title: "Secure Communication Suite: An Integrated Cryptography Application in Python",
  description: "CSE461 final project report (IEEE format)",
  styles: { default: { document: { run: { font: FONT, size: 20 } } } },
  sections: [
    { properties: { page }, children: front },
    { properties: { page, type: SectionType.CONTINUOUS, column: { count: 2, space: COL_GAP, equalWidth: true } }, children: C },
    { properties: { page, type: SectionType.CONTINUOUS }, children: A },
    { properties: { page, type: SectionType.CONTINUOUS, column: { count: 2, space: COL_GAP, equalWidth: true } }, children: C2 },
    // A continuous break after the last two-column section makes Word balance its columns.
    { properties: { page, type: SectionType.CONTINUOUS }, children: [new Paragraph({ children: [] })] },
  ],
});
Packer.toBuffer(doc).then((buf) => { fs.writeFileSync(OUT, buf); console.log("wrote", OUT, buf.length, "bytes"); });
