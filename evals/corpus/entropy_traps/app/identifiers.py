"""
Shapes that score high on Shannon entropy but are not credentials.

Every line here was reduced from a real false positive produced against
installed third-party packages (pygments, rich) — not invented. Entropy alone
cannot separate a random key from a long distinct-character identifier.
"""

COCOA_INTERFACES = {"ABPersonViewController", "AVCaptureVideoPreviewLayer"}

ALPHABET = "abcdefghijklmnopqrstuvwxyz"

CSS_CLASSNAMES = ["displayFlexJustifyBetween", "gridTemplateColumnsAuto"]
