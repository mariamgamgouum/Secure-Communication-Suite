"""Draw the report's figures with PyMuPDF and save them as 300-dpi PNGs."""
import sys
from pathlib import Path

import pymupdf

OUT = Path(sys.argv[1])
BLACK, GREY, LIGHT, BLUE = (0, 0, 0), (0.35, 0.35, 0.35), (0.93, 0.93, 0.93), (0.86, 0.91, 0.97)
FONT, BOLD = "tiro", "tibo"  # Times Roman / Times Bold


def box(page, r, title, lines=(), fill=LIGHT, size=8.5):
    page.draw_rect(r, color=BLACK, fill=fill, width=0.7)
    y = r.y0 + size + 3
    page.insert_text((r.x0 + (r.width - pymupdf.get_text_length(title, BOLD, size)) / 2, y), title,
                     fontname=BOLD, fontsize=size)
    for line in lines:
        y += size + 1.5
        s = size - 1
        page.insert_text((r.x0 + (r.width - pymupdf.get_text_length(line, FONT, s)) / 2, y), line,
                         fontname=FONT, fontsize=s)


def arrow(page, p, q, width=0.7, color=BLACK, head=4):
    page.draw_line(p, q, color=color, width=width)
    v = pymupdf.Point(q) - pymupdf.Point(p)
    n = (v.x ** 2 + v.y ** 2) ** 0.5
    ux, uy = v.x / n, v.y / n
    a = pymupdf.Point(q.x - head * ux + head * 0.5 * uy, q.y - head * uy - head * 0.5 * ux)
    b = pymupdf.Point(q.x - head * ux - head * 0.5 * uy, q.y - head * uy + head * 0.5 * ux)
    page.draw_polyline([a, q, b], color=color, fill=color, closePath=True, width=width)


def center_text(page, x, y, text, size=7.5, font=FONT, color=BLACK):
    page.insert_text((x - pymupdf.get_text_length(text, font, size) / 2, y), text,
                     fontname=font, fontsize=size, color=color)


def save(doc, name):
    pix = doc[0].get_pixmap(dpi=300)
    pix.save(OUT / name)


# --- Fig. 1: architecture ---------------------------------------------------------
W, H = 330, 258
doc = pymupdf.open()
page = doc.new_page(width=W, height=H)
R = pymupdf.Rect
box(page, R(10, 8, W - 10, 38), "Command-line interface (securecomm)",
    ["hash · encrypt/decrypt · keygen · export/import/send/receive-key · pki · server · client"], fill=BLUE)
box(page, R(10, 52, W - 10, 98), "Internet Services Security (securecomm.network)",
    ["handshake: certificate check + RSA key exchange + HKDF",
     "channel: AES-GCM frames · storage: encrypted files · server / client · PKI"], fill=BLUE)
box(page, R(10, 112, 160, 158), "Authentication",
    ["CA, certificates", "challenge-response login", "revocation, expiry"])
box(page, R(170, 112, W - 10, 158), "Key Management",
    ["keygen (AES, RSA, scrypt)", "keystore (AES-GCM) · lifecycle", "distribution (bundles, wrapping)"])
box(page, R(10, 180, 110, 226), "Block Cipher", ["AES-256-GCM", "messages and files"])
box(page, R(115, 180, 215, 226), "Public Key", ["RSA, hand-written", "encrypt · sign"])
box(page, R(220, 180, W - 10, 226), "Hashing", ["SHA-256", "integrity · key IDs"])
page.draw_rect(R(10, 236, W - 10, 252), color=GREY, fill=(1, 1, 1), width=0.5, dashes="[2] 0")
center_text(page, W / 2, 247, "config: AES-256, 12-byte GCM nonce, 16-byte tag, RSA-2048, host/port", 7, color=GREY)
for x in (85, 245):
    arrow(page, pymupdf.Point(x, 38), pymupdf.Point(x, 52))
    arrow(page, pymupdf.Point(x, 98), pymupdf.Point(x, 112))
# Authentication and key management both use the three primitives: one shared "uses" line.
for x in (85, 245):
    page.draw_line((x, 158), (x, 168), color=BLACK, width=0.7)
page.draw_line((60, 168), (270, 168), color=BLACK, width=0.7)
for x in (60, 165, 270):
    arrow(page, pymupdf.Point(x, 168), pymupdf.Point(x, 180))
save(doc, "fig1_architecture.png")

# --- Fig. 2: connection protocol --------------------------------------------------
W, H = 330, 300
doc = pymupdf.open()
page = doc.new_page(width=W, height=H)
CX, SX = 50, 280
box(page, R(CX - 38, 6, CX + 38, 26), "Client", fill=BLUE, size=9)
box(page, R(SX - 38, 6, SX + 38, 26), "Server", fill=BLUE, size=9)
for x in (CX, SX):
    page.draw_line((x, 26), (x, H - 8), color=GREY, width=0.5, dashes="[3] 0")

y = 44
def msg(text, to_server, note=None, enc=False):
    global y
    p, q = (pymupdf.Point(CX, y), pymupdf.Point(SX, y)) if to_server else (pymupdf.Point(SX, y), pymupdf.Point(CX, y))
    arrow(page, p, q, width=0.9 if enc else 0.7, color=(0.1, 0.25, 0.55) if enc else BLACK)
    center_text(page, (CX + SX) / 2, y - 3, text, 7.5)
    if note:
        center_text(page, (CX + SX) / 2, y + 8, note, 6.5, color=GREY)
    y += 26 if note else 20

def step(x, text, lines=1):
    global y
    w = max(pymupdf.get_text_length(t, FONT, 6.8) for t in text.split("\n")) + 8
    r = R(x - w / 2, y - 8, x + w / 2, y - 8 + 9 * lines + 4)
    page.draw_rect(r, color=GREY, fill=(1, 1, 1), width=0.5)
    for i, t in enumerate(text.split("\n")):
        center_text(page, x, y + i * 9, t, 6.8)
    y += 9 * lines + 10

center_text(page, W / 2, y - 8, "Handshake (plain JSON frames)", 7.5, BOLD); y += 6
msg("certificate(server), server_random (32 B)", False)
step(CX + 10, "check CA signature,\ndates, subject = server", 2)
msg("RSA-Enc(pk_server, secret), client_random", True, "bad padding: server continues with a random secret")
step((CX + SX) / 2, "both: K = HKDF-SHA256(secret, client_random || server_random)"); y += 4
center_text(page, W / 2, y - 2, "Login and commands (AES-256-GCM under K, numbered frames)", 7.5, BOLD); y += 10
msg("login: certificate(alice)", True, enc=True)
step(SX - 20, "issuer, CA signature,\ndates, revocation", 2)
msg("challenge (32 random bytes, 60 s, single use)", False, enc=True)
msg("Sign(sk_alice, context || challenge)", True, enc=True)
msg("login_ok (identity = certificate subject)", False, enc=True)
msg("chat / upload / list / download  (SHA-256 checked)", True, enc=True)
save(doc, "fig2_protocol.png")
print("ok")
