
"""
ATAQUE 03: REPLAY (REENVÍO DE MENSAJES)

Simula un atacante que captura un mensaje legítimo enviado
por Alice a Bob y lo vuelve a enviar después de su recepción.

Resultado esperado:
El sistema identifica que el mensaje ya fue procesado y lo rechaza.
"""

import json
import secrets

from e2ee.cliente import Cliente
from e2ee.red import CanalSimulado
from e2ee.servidor import Servidor


def ejecutar_ataque():

    print("=" * 65)
    print("ATAQUE 03: REPLAY (REENVÍO DE MENSAJES)")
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

    # 2. Preparar almacenamiento para capturar el mensaje
    mensajes_capturados = []

    def interceptar_mensaje(metodo, args):

        if metodo == "enviar":
            sobre = json.loads(json.dumps(args["sobre"]))
            mensajes_capturados.append(sobre)

            print("\n[!] Atacante interceptando el mensaje...")
            print("[!] Mensaje legítimo capturado.")

        return args

    # 3. Activar interceptor
    canal.interceptor = interceptar_mensaje

    print("\n[*] Alice envía un mensaje legítimo a Bob...")

    alice.enviar("bob", "Transferencia de prueba de 10 pesos.")

    # Desactivar interceptor
    canal.interceptor = None

    # 4. Bob recibe el mensaje original
    print("\n[*] Bob recibe el mensaje original...")

    recibidos = bob.recibir()

    if recibidos:
        print("[+] Mensaje recibido correctamente:")
        print(f"    {recibidos[0]['texto']}")
    else:
        print("[ERROR] Bob no recibió el mensaje original.")
        return

    # 5. El atacante reenvía el mismo mensaje capturado
    print("\n[!] El atacante intenta reenviar el mensaje capturado...")

    servidor.enviar(alice.token, mensajes_capturados[0])

    print("[!] Mensaje repetido enviado nuevamente al servidor.")

    # 6. Bob intenta recibir el mensaje repetido
    print("\n[*] Bob intenta recibir nuevamente...")

    recibidos_replay = bob.recibir()

    # 7. Comprobar el resultado
    print("\n" + "=" * 65)

    if not recibidos_replay and bob.rechazados:

        motivo = bob.rechazados[-1]["motivo"]

        if "Replay" in motivo:

            print("[OK] ATAQUE REPLAY DETECTADO.")
            print("El sistema identificó que el mensaje ya había sido recibido.")
            print("Bob rechazó el mensaje repetido.")
            print("No se procesó dos veces la misma información.")

        else:
            print("[ERROR] El mensaje fue rechazado por otro motivo:")
            print(motivo)

    else:
        print("[ERROR] El sistema no detectó correctamente el reenvío.")

    print("\n" + "=" * 65)
    print("FIN DE LA PRUEBA")
    print("=" * 65)


if __name__ == "__main__":
    ejecutar_ataque()
