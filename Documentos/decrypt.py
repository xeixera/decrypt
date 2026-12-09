import base64
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BASE64_KEY = "S21UaXpJNlhSdThabTlhY0VYUTJjemVsVlFoYUR1T08="
SALT = b"VenomRATByVenom"
ITERATIONS = 50000


def derive_aes_key(b64_key: str) -> bytes:
    master_key = base64.b64decode(b64_key.strip()).decode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA1(),
        length=32,
        salt=SALT,
        iterations=ITERATIONS,
    )
    return kdf.derive(master_key.encode("utf-8"))


def decrypt_bytes(b64_payload: str, key: bytes) -> bytes:
    raw = base64.b64decode(b64_payload.strip())
    if len(raw) < 48:
        raise ValueError("Payload curto demais (< 48 bytes para cabeçalho + IV).")

    # Pula os 32 bytes iniciais (HMAC) e lê os 16 bytes seguintes (IV)
    iv = raw[32:48]
    ciphertext = raw[48:]

    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded_plain = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded_plain) + unpadder.finalize()


def decrypt_field(b64_payload: str, key: bytes) -> str:
    data = decrypt_bytes(b64_payload, key)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return f"<binário {len(data)} bytes | base64: {base64.b64encode(data).decode()}>"


if __name__ == "__main__":
    aes_key = derive_aes_key(BASE64_KEY)

    encrypted_settings = {
        "Por_ts": "dWOaGwYZuQh7eJ+Uyv+MU5qHomvcZqhC/RXU5T3l6YF01wMftpqjzj17TUiFZjY9ntXAjHIajcWsUzCNlZC67g==",
        "Hos_ts": "1wJ76CGm4lVQzhM/95gZVF5omfp+vM/AXl0KBmasJESATxqe4JN0wb6npb4/wRbSR9YGqpQ2J3o2xfyMbruqWw==",
        "Ver_sion": "YjTm3FociIklmJlIgJy7+c/CULZqEu1x9r9X6RGvMi/jVOeTnGcQNcjL+1C9z0KeYUFP8dOXc0bgkdgNYmqECERQy8/c5TqAOD4d2w++/34=",
        "In_stall": "oNtAGlntpp0VbnF18Uohl8v9PtdbM4PFzrK9aWRsUS3Mbdvwdrx9aDbeZs0cjBBLCadRlUcDm/dRQLeliWN3Xg==",
        "MTX": "2UHMihb7/CGDRHN+QOKh3iTsmNG0xpzrCcw6qbuDfm9FVA/XNk0MWHlr7Bd0QzH3q+XXC6xAdxTirFg3YRA5mw==",
        "Certifi_cate": "Ua4LJf/LLMGpjmBS4+ezyBTq8XhBnjh55Qt8bwT8wWfOKEcjhATuGby4fXYr44pDi+lqCYv9Nwle5/bF3xfWF1fxjROc+UdxW7wLFdpy7JzeFKK1hPm/B6yOKAjlvcXZ+ZRoWNwYaLcn+DthcgjXcUUUUThMr2rakW2RCDaDpCYAZD4DqrS+ef9mQtX+7ih/ZSXMdjKmPfqrKUhC999clLcQ+LlUOLPNurvfnU5Q2IQSMrPefYjimWsyM3U7XglqK2bFpitYiqfDqVh4GYEf0WNsXb1VsemwMkSV49K27Bhgi1evjZ7m20HsTfsxvKAed/BOMNltFrR8FGDyvGwgWgkjqXvHA+BX4m25t3og2NgKLtQ4DwrvPKQcVmrnaeuzpgttao/A7Hl9u0Kadz8ySD4qDPZSLyoxDaKm3Sg8hleWFbaRwQj1boRBfdKpASYQUKL5UdTjPmlT2JOlW+xLoSC+MQgt1prABoLsdWSjVvPMVlBpzwpQ7nwAPlP0eCmIA7/EFcmEcm+4mD92NRzypkEe84HW4WSLbAIiyJrkwf2YMrnn1jcb3j2+6OcOzILZODTeeiBsovdulw2fzygR9Dc77VdlqYTxLuhpI/TJiY/wWx6RIzZsEXZbIYPJN4ZcJgS+z+j5h+Zacwk5bwOFhx/0y3sB7yYtBpu4yWRFsAi7VnqtMEKMIGr8yRzPQq3VWj/GTAFaBaZAKYmRrigVdjpKJz3siRWsFzPT8qgmq8lun0ebtpC13qE0MFMIr2ZygY8CcmgRII8Gk3cfyN42dqT0xmNGYH8ygc/GTXPlP7ZDwDJSlVT9erI1TALmYCumVwThJ0oWohKlcUZpKZ/xy4EDmLLiXtSndv6L2pMBvj9kgKpIzApkOb+FXOfBPy4wLimyEhIYyD+f1PXxSJo4LwNszjsEKWdO9jGzmtSiTkY+Tupzz4vYIq1PnKZGqnI0dCs2omfiIoLWiw1bIm4xi7mijsf6US7KBW88z48hYKOsBTPLTz2lwPjOqNVr5z4d8wqe6LaNomg9Z6TFV7Y/kU3Shzo7hbmaVUydisrciTQuaxTkPCnFGcTIW1q//3SA",
        "Server_signa_ture": "4nSLe32dGFAQJYJE1SRG6B/HDm3ciltNuwFL1HvCJ26QudOn6caw10OesdDEYfYTnZsSyUDsyr/B/xqaxAFMScSaWemi2ehWVxSadlsEZOpRSgCLuOtei4Jlq4MbBFLwZC+QW32i6KnEPF1u4wg6nph6Dm06EnJks4vUjCTxWiHSpCYs2hSGmEZQ/FyRIKnSftecTIZhXu001V/brmgTcoYp9GNpzjAKaGBoE1k4Sl6ES9BzwjOjaSLd7Zwlt3JPR1xq9iXqAcq7n8kiCVBFa2zhsqHuv2GRQCu9hRwalEA=",
        "Paste_bin": "QbbzkvwruPYT+j1uvkuuW/5w67Q8mToscAch9OIsrBcoKmUyggbJAuv0hdIzvgr7g3F8aYG0FhxAiHRQ3l8VJqtLmRXLC3jGY1jcSV9CAiQ580/Ext4w9gcryVUiH4Za",
        "BS_OD": "z4o6SI8C3t7w4eV2YlHZx5+bfg+jI+fTSiDqJdf1m4wA8p32Vf6cjrzlA1ypcqpLk+vippXv1ZioBQXb4AJLMA==",
        "Group": "3vwdNyzr5Ubqyo+Q5rqFXQdWKKU3FL7lpWFCtNm+SQgbKrppAablYuIW6PE/1Nf+GLZJyrRyKSpoQBerV1HSWQ==",
        "Anti_Process": "3EZpAhHm8aMC1BijxR4zCehJ8hkgKvSX4rQXBxwyjnM3FY5E8ud6Jz+NDqMnPN3Ic5y7MkWuFzCZAndbriXAzA==",
        "An_ti": "1mcj+aVscF1nc85uYeIFTbxxLfHSWxgf2FQaafKq9y1SE30/px68mo+e/OczLGyRwEOj+nojFE6wf0EMjsObTw==",
    }

    for campo, valor in encrypted_settings.items():
        try:
            print(f"{campo}: {decrypt_field(valor, aes_key)}")
        except Exception as e:
            print(f"{campo}: erro -> {e}")

    print(f"Install_Folder: %AppData%")
    print(f"Install_File: java.exe")
    print(f"De_lay: 1")
    print(f"Hw_id: None")


'''
Por_ts: null
Hos_ts: null
Ver_sion: Venom Pwn3rzs' Edtition v6.0.1
In_stall: true
MTX: mhdkdxtdzuvx
Certifi_cate: MIICOTCCAaKgAwIBAgIVAPz845HDlrRqW7ZxCSYwaSi5UngRMA0GCSqGSIb3DQEBDQUAMGoxGDAWBgNVBAMMD1Zlbm9tUkFUIFNlcnZlcjETMBEGA1UECwwKcXdxZGFuY2h1bjEfMB0GA1UECgwWVmVub21SQVQgQnkgcXdxZGFuY2h1bjELMAkGA1UEBwwCU0gxCzAJBgNVBAYTAkNOMB4XDTIyMDYyNDE3NDUxM1oXDTMzMDQwMjE3NDUxM1owEzERMA8GA1UEAwwIVmVub21SQVQwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAKZluoEWKPOPJ2WdGBbkiqCcb5cjuR6BPkZvno0/CSu5lsqLKsDj5wWMeqt0OwWS4q8TnDbsyo95DmcwUyP9YhaHJ/8J2++nZDYJ4m3hD2SqV0mS+CZ6dPL68aqK+skmdBcEqWaM5Jfj4ri/crSwvYs0pW8Vx2rD9g52ARw7M/1FAgMBAAGjMjAwMB0GA1UdDgQWBBQM6yVm6TxEN55AxFsCfs1jgRadojAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBDQUAA4GBABsl/8c/6uD6AW+ZQoghg4EPzfmRv+fv7Ngp2qvJoNGNzJvllbhuzNOO0crJUcAZPZSeyPnWNn05lIhHkgoi3afbbNWGC87FXU0S6NLgvETA2YG1otm9Zvg0XceLejEi0IBoO6UN4V0DqL/Kv/KVny7Z/lAt/PAObZJPwPplQYnz
Server_signa_ture: LNnLIYWnxIryLNsshtDehCqkoj+4/p8mTnsXkWioRnIqHxwZbO1UkpGNMuqQ0mJLPuMDosHYG6deW4AYMukJZPbjfSJIM8p6EnnW4FWobevmE8UevhB6lasfabG8huaBeSSMrblyav+jrX0xiKgxYoZ5kb8j7Zo9o2wrMys57eM=
Paste_bin: https://pastebin.com/raw/nCjv2vt6
BS_OD: false
Group: Default
Anti_Process: false
An_ti: false
Install_Folder: %AppData%
Install_File: java.exe
De_lay: 1
Hw_id: None
'''