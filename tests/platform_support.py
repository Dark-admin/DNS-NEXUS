"""Guardas de plataforma para la suite.

La suite ejercita permisos POSIX (chmod 600), enlaces simbólicos, FIFO y la
semántica de sockets del kernel. En Windows esos casos no se pueden reproducir
con fidelidad: se omiten con un motivo explícito en lugar de fallar y tapar
regresiones reales. En Linux —la plataforma de la CI y del producto— se
ejecutan siempre.
"""
import sys
import unittest

LINUX = sys.platform.startswith("linux")

requires_linux = unittest.skipUnless(
    LINUX,
    "Requiere Linux: permisos POSIX, enlaces simbólicos o semántica de sockets",
)
