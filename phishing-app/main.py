# Simple Phishing Detector (Unikernel)

def check_url(url):
    print(f"\n--- Analizando: {url} ---")
    
    # 1. Detectar IPs (Común en phishing)
    domain_part = url.split('/')[2:3][0] if len(url.split('/')) > 2 else ""
    if any(char.isdigit() for char in domain_part):
        print("[!] ALERTA: La URL utiliza una IP o números sospechosos en el dominio.")
        return True

    # 2. Palabras clave de urgencia/engaño
    keywords = ['login', 'verify', 'bank', 'secure', 'update', 'paypal']
    if any(word in url.lower() for word in keywords):
        print("[!] ALERTA: Palabra clave sospechosa detectada.")
        return True

    print("[+] La URL parece legítima (Heurística básica).")
    return False

# Pruebas automáticas al arrancar
urls = [
    "http://192.168.1.10/login",
    "https://paypal-secure-update.com",
    "https://google.com"
]

for u in urls:
    check_url(u)

print("\n[INFO] Análisis completado. El Unikernel se detendrá ahora.")
