
"""
ATAQUE 01: Sustitución de Signed Prekey (SPK)

Objetivo:
Simular un servidor malicioso que reemplaza la SPK
pública de Bob por una clave controlada por el atacante.

Defensa esperada:
Alice verifica la firma de la SPK y rechaza la sesión
cuando detecta que la clave fue modificada.
"""

import secrets

from e2ee import primitivas as P
from e2ee.cliente import Cliente
from e2ee.red import CanalSimulado, b64
from e2ee.servidor import Servidor


def ejecutar_ataque():
    print("=" * 60)
    print("ATAQUE 01: SUSTITUCION DE SIGNED PREKEY")
    print("=" * 60)

    servidor = Servidor()
    canal = CanalSimulado(servidor)

    try:
        # 1. Crear y registrar los clientes
        alice = Cliente("alice", canal)
        bob = Cliente("bob", canal)

        password_alice = secrets.token_urlsafe(12)
        password_bob = secrets.token_urlsafe(12)

        alice.registrar(password_alice)
        bob.registrar(password_bob)

        alice.login(password_alice)
        bob.login(password_bob)

        print("\n[+] Alice y Bob registrados correctamente.")

        # 2. El atacante genera su propia clave X25519
        _, clave_falsa = P.x25519_generar()

        print("[+] El atacante genero una clave publica falsa.")

        # 3. Interceptar y modificar la clave publica de Bob
        obtener_bundle_original = servidor.obtener_bundle

        def bundle_manipulado(token, usuario):
            bundle = obtener_bundle_original(token, usuario)

            if usuario == "bob":
                print("[!] Interceptando el bundle de Bob...")
                bundle["spk"] = b64(clave_falsa)
                print("[!] Signed Prekey reemplazada.")

            return bundle

        servidor.obtener_bundle = bundle_manipulado

        # 4. Alice intenta establecer una sesion
        print("\n[*] Alice intenta enviar un mensaje a Bob...")

        try:
            alice.enviar("bob", "Mensaje de prueba")

            print("\n[ERROR] El ataque no fue detectado.")
            print("La sesion no deberia haberse establecido.")

        except P.AutenticacionFallida:
            print("\n[OK] ATAQUE DETECTADO.")
            print("La firma de la SPK no es valida.")
            print("Alice rechazo el establecimiento de la sesion.")

        finally:
            servidor.obtener_bundle = obtener_bundle_original

    finally:
        servidor.bd.close()

    print("\n" + "=" * 60)
    print("FIN DE LA PRUEBA")
    print("=" * 60)


if __name__ == "__main__":
    ejecutar_ataque()
