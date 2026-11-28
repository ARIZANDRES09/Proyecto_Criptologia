
"""
ATAQUE 02: MODIFICACIÓN DEL TEXTO CIFRADO

Simula un atacante que intercepta un mensaje enviado por Alice
a Bob y modifica un byte del texto cifrado antes de que llegue
al servidor.

Resultado esperado:
ChaCha20-Poly1305 detecta la alteración y Bob rechaza el mensaje.
"""

import secrets

from e2ee.cliente import Cliente
from e2ee.primitivas import AutenticacionFallida
from e2ee.red import CanalSimulado, b64, unb64
from e2ee.servidor import Servidor


def ejecutar_ataque():

    print("=" * 65)
    print("ATAQUE 02: MODIFICACIÓN DEL TEXTO CIFRADO")
    print("=" * 65)

    # 1. Preparar servidor y clientes
    servidor = Servidor()
    canal = CanalSimulado(servidor)

    alice = Cliente("alice", canal)
    bob = Cliente("bob", canal)

    pw_alice = secrets.token_urlsafe(12)
    pw_bob = secrets.token_urlsafe(12)

    alice.registrar(pw_alice)
    bob.registrar(pw_bob)

    alice.login(pw_alice)
    bob.login(pw_bob)

    print("\n[+] Alice y Bob registrados correctamente.")

    # 2. Definir el interceptor malicioso
    ataque_detectado = False

    def modificar_mensaje(metodo, args):

        nonlocal ataque_detectado

        if metodo == "enviar" and args["sobre"]["para"] == "bob":

            print("\n[!] Atacante interceptando el mensaje...")

            ciphertext = bytearray(
                unb64(args["sobre"]["ct"])
            )

            # Modificar un byte del texto cifrado
            ciphertext[0] ^= 1

            args["sobre"]["ct"] = b64(bytes(ciphertext))

            ataque_detectado = True

            print("[!] Se modificó un byte del texto cifrado.")
            print("[!] El mensaje alterado fue enviado al servidor.")

        return args

    # 3. Activar el interceptor
    canal.interceptor = modificar_mensaje

    print("\n[*] Alice intenta enviar un mensaje a Bob...")

    alice.enviar("bob", "Este mensaje será modificado por el atacante.")

    # 4. Desactivar el interceptor para que Bob reciba el mensaje alterado
    canal.interceptor = None

    print("\n[*] Bob intenta recibir y descifrar el mensaje...")

    mensajes = bob.recibir()

    # 5. Comprobar el resultado
    print("\n" + "=" * 65)

    if ataque_detectado and len(mensajes) == 0 and bob.rechazados:

        motivo = bob.rechazados[-1]["motivo"]

        if "AutenticacionFallida" in motivo:

            print("[OK] ATAQUE DETECTADO CORRECTAMENTE.")
            print("La autenticación del mensaje falló.")
            print("ChaCha20-Poly1305 detectó la modificación.")
            print("Bob rechazó el mensaje y no mostró su contenido.")

        else:
            print("[ERROR] El mensaje fue rechazado por otro motivo:")
            print(motivo)

    else:
        print("[ERROR] No se pudo confirmar la detección del ataque.")

    print("\n" + "=" * 65)
    print("FIN DE LA PRUEBA")
    print("=" * 65)


if __name__ == "__main__":
    ejecutar_ataque()
