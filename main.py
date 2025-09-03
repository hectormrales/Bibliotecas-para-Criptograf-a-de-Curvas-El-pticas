# -----------------------------------------------------------------------------
# Este programa utiliza la biblioteca 'cryptography' para implementar la firma
# y verificación digital usando criptografía de curvas elípticas (ECC) y ECDSA.
#
# Bibliotecas principales usadas:
# - cryptography.hazmat.primitives.asymmetric.ec: Para generar claves ECC y firmar/verificar.
# - cryptography.hazmat.primitives.hashes: Para aplicar el hash SHA256 en la firma.
# - cryptography.hazmat.primitives.serialization: Para guardar/cargar claves públicas.
#
# Primitiva implementada: Firma digital (ECDSA) sobre archivos de texto (.txt).
#
# Curvas soportadas: SECP256R1, SECP384R1, SECP521R1, SECP256K1.
# Cada curva tiene un tamaño en bits y su equivalencia aproximada en seguridad RSA.
# -----------------------------------------------------------------------------
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

# Tabla de equivalencias ECC vs RSA (puedes usar esta para tu reporte)
ECC_RSA_EQUIVALENCE = {
    "SECP256R1 (256 bits)": "RSA 3072 bits",
    "SECP384R1 (384 bits)": "RSA 7680 bits",
    "SECP521R1 (521 bits)": "RSA 15360 bits",
    "SECP256K1 (256 bits)": "RSA 3072 bits",
}

# Diccionario de curvas soportadas por cryptography
CURVES = {
    "SECP256R1 (NIST P-256)": ec.SECP256R1,
    "SECP384R1 (NIST P-384)": ec.SECP384R1,
    "SECP521R1 (NIST P-521)": ec.SECP521R1,
    "SECP256K1 (Bitcoin)": ec.SECP256K1,
}

class ECCApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Criptografía ECC: Firma y Verificación")
        self.root.geometry("900x700")
        self.root.minsize(900, 700)
        self.root.configure(bg="#f4f6fa")
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TButton", font=("Arial", 13), padding=10, background="#4a90e2", foreground="white")
        style.configure("TLabel", font=("Arial", 13), background="#f4f6fa")
        style.configure("TCombobox", font=("Arial", 13))

        # Variable para la curva seleccionada (debe ir antes del Combobox)
        self.selected_curve = tk.StringVar(value="SECP256R1 (NIST P-256)")

        # Frame principal para mejor organización
        main_frame = tk.Frame(root, bg="#f4f6fa")
        main_frame.pack(fill=tk.BOTH, expand=True, padx=40, pady=30)

        tk.Label(main_frame, text="Criptografía ECC: Firma y Verificación", font=("Arial", 22, "bold"), bg="#f4f6fa", fg="#4a90e2").pack(pady=(10, 10))
        tk.Label(main_frame, text="Seleccione archivo de texto (.txt):", font=("Arial", 13), bg="#f4f6fa").pack(anchor="w")
        self.file_label = tk.Label(main_frame, text="No seleccionado", font=("Arial", 12), bg="#f4f6fa", fg="#888")
        self.file_label.pack(anchor="w")
        ttk.Button(main_frame, text="Seleccionar archivo", command=self.select_file).pack(pady=5, anchor="w")

        tk.Label(main_frame, text="Seleccione la curva elíptica:", font=("Arial", 13), bg="#f4f6fa").pack(pady=(15, 0), anchor="w")
        self.curve_menu = ttk.Combobox(main_frame, textvariable=self.selected_curve, values=list(CURVES.keys()), state="readonly", width=35)
        self.curve_menu.pack(anchor="w")
        self.curve_desc_label = tk.Label(main_frame, text="", font=("Arial", 12, "italic"), bg="#f4f6fa", fg="#4a90e2")
        self.curve_desc_label.pack(pady=(5,0), anchor="w")
        self.curve_menu.bind("<<ComboboxSelected>>", self.update_curve_description)
        self.update_curve_description()

        btn_frame = tk.Frame(main_frame, bg="#f4f6fa")
        btn_frame.pack(pady=10, anchor="w")
        ttk.Button(btn_frame, text="Firmar archivo", command=self.sign_file).pack(side=tk.LEFT, padx=8)
        ttk.Button(btn_frame, text="Verificar firma", command=self.verify_file).pack(side=tk.LEFT, padx=8)

        self.result_label = tk.Label(main_frame, text="", font=("Arial", 13, "bold"), bg="#f4f6fa")
        self.result_label.pack(pady=(10, 0), anchor="w")

        tk.Label(main_frame, text="Explicación del proceso:", font=("Arial", 13, "underline"), bg="#f4f6fa").pack(pady=(15,0), anchor="w")
        self.process_explanation = tk.Text(main_frame, height=7, width=90, font=("Arial", 12), bg="#eaf1fb", fg="#222")
        self.process_explanation.pack(pady=(5,0), anchor="w")
        self.show_process_explanation()

        tk.Label(main_frame, text="Equivalencia ECC vs RSA:", font=("Arial", 13, "underline"), bg="#f4f6fa").pack(pady=(15, 0), anchor="w")
        self.equiv_table = tk.Text(main_frame, height=8, width=70, font=("Consolas", 12), bg="#eaf1fb", fg="#222")
        self.equiv_table.pack(anchor="w")
        self.show_equiv_table()

        tk.Label(main_frame, text="Desarrollado para la materia: Select Topics in Cryptography", font=("Arial", 11, "italic"), bg="#f4f6fa", fg="#888").pack(pady=(20,0), anchor="e")

    def select_file(self):
        """Permite al usuario seleccionar un archivo de texto (.txt) a firmar/verificar."""
        self.file_path = filedialog.askopenfilename(filetypes=[("Text files", "*.txt")])
        self.file_label.config(text=self.file_path if self.file_path else "No seleccionado")

    def sign_file(self):
        """Genera claves ECC, firma el archivo seleccionado, y guarda la firma y clave pública."""
        if not self.file_path:
            messagebox.showerror("Error", "Selecciona un archivo primero.")
            return

        try:
            curve_cls = CURVES[self.selected_curve.get()]
        except KeyError:
            messagebox.showerror("Error", "Curva no soportada.")
            return

        # Usamos cryptography.hazmat.primitives.asymmetric.ec para ECC:
        # ec.generate_private_key(curve) genera una clave privada ECC.
        # La clave pública se obtiene con .public_key()
        self.private_key = ec.generate_private_key(curve_cls())
        self.public_key = self.private_key.public_key()

        # Leer el archivo (binario)
        with open(self.file_path, "rb") as f:
            mensaje = f.read()

        # Usamos el método .sign() de la clave privada ECC, con ECDSA y SHA256.
        # ECDSA (Elliptic Curve Digital Signature Algorithm) es el algoritmo de firma.
        # hashes.SHA256() es el hash aplicado al mensaje antes de firmar.
        self.signature = self.private_key.sign(mensaje, ec.ECDSA(hashes.SHA256()))

        # La firma se guarda en 'firma.bin' (binario).
        # La clave pública se serializa en formato PEM usando serialization.
        with open("firma.bin", "wb") as f:
            f.write(self.signature)
        with open("clave_publica.pem", "wb") as f:
            f.write(self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))

        self.result_label.config(
            text="Archivo firmado correctamente.\nFirma guardada en firma.bin\nClave pública en clave_publica.pem"
        )

    def verify_file(self):
        """Verifica la firma digital del archivo seleccionado usando la clave pública."""
        if not self.file_path:
            messagebox.showerror("Error", "Selecciona un archivo primero.")
            return

        try:
            # Leer archivo original, firma y clave pública
            with open(self.file_path, "rb") as f:
                mensaje = f.read()
            with open("firma.bin", "rb") as f:
                signature = f.read()
            with open("clave_publica.pem", "rb") as f:
                public_key = serialization.load_pem_public_key(f.read())

            # Usamos el método .verify() de la clave pública ECC, con ECDSA y SHA256.
            # Si la firma es válida, no lanza excepción. Si es inválida, lanza InvalidSignature.
            public_key.verify(signature, mensaje, ec.ECDSA(hashes.SHA256()))
            self.result_label.config(text="Firma válida.")
        except InvalidSignature:
            self.result_label.config(text="Firma inválida.")
        except Exception as e:
            self.result_label.config(text=f"Error: {str(e)}")

    def update_curve_description(self, event=None):
        """Actualiza la descripción de la curva seleccionada en la interfaz."""
        descs = {
            "SECP256R1 (NIST P-256)": "Curva recomendada por NIST, ampliamente usada en aplicaciones seguras. Tamaño: 256 bits.",
            "SECP384R1 (NIST P-384)": "Curva NIST de mayor seguridad, utilizada en sistemas que requieren mayor robustez. Tamaño: 384 bits.",
            "SECP521R1 (NIST P-521)": "Curva NIST de máxima seguridad estándar, utilizada en aplicaciones críticas. Tamaño: 521 bits.",
            "SECP256K1 (Bitcoin)": "Curva utilizada en Bitcoin y criptomonedas, optimizada para eficiencia. Tamaño: 256 bits."
        }
        curva = self.selected_curve.get()
        self.curve_desc_label.config(text=descs.get(curva, ""))

    def show_process_explanation(self):
        """Muestra una explicación del proceso de firma y verificación en la interfaz."""
        texto = (
            "Proceso de firma:\n"
            "1. Se genera un par de claves ECC (privada y pública) usando la curva seleccionada.\n"
            "2. El archivo de texto se lee y se firma digitalmente con ECDSA y SHA256.\n"
            "3. La firma y la clave pública se guardan en archivos.\n\n"
            "Proceso de verificación:\n"
            "1. Se carga el archivo original, la firma y la clave pública.\n"
            "2. Se verifica la autenticidad del archivo usando ECDSA y SHA256.\n"
            "3. Se informa si la firma es válida o inválida."
        )
        self.process_explanation.delete("1.0", tk.END)
        self.process_explanation.insert(tk.END, texto)
        self.process_explanation.config(state="disabled")

    def show_equiv_table(self):
        """Muestra la tabla comparativa ECC vs RSA en la interfaz."""
        self.equiv_table.delete("1.0", tk.END)
        self.equiv_table.insert(tk.END, "Curva elíptica\t \t Equivalente RSA\n")
        self.equiv_table.insert(tk.END, "-"*40 + "\n")
        for k, v in ECC_RSA_EQUIVALENCE.items():
            self.equiv_table.insert(tk.END, f"{k}\t=  {v}\n")
        self.equiv_table.config(state="disabled")

if __name__ == "__main__":
    # Inicia la aplicación gráfica
    root = tk.Tk()
    app = ECCApp(root)
    root.mainloop()