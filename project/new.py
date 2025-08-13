import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from PIL import Image, ImageTk
import os
import base64

class AESApp:
    def __init__(self, root):
        self.root = root
        self.root.title("AES-256 CryptoSafe")
        self.root.geometry("800x600")
        self.style = ttk.Style()
        self.style.theme_use('clam')
        
        self.create_widgets()
        self.setup_layout()
    
    def create_widgets(self):
        self.notebook = ttk.Notebook(self.root)
        
        # Text Encryption Tab
        self.text_frame = ttk.Frame(self.notebook)
        self.create_text_tab()
        
        # Image Encryption Tab
        self.image_frame = ttk.Frame(self.notebook)
        self.create_image_tab()
        
        self.notebook.add(self.text_frame, text="Text Encryption")
        self.notebook.add(self.image_frame, text="Image Encryption")
    
    def create_text_tab(self):
        ttk.Label(self.text_frame, text="Enter Text:").pack(pady=5)
        self.text_input = tk.Text(self.text_frame, height=5, width=70)
        self.text_input.pack(pady=5)
        
        ttk.Label(self.text_frame, text="Encryption Key (32 bytes):").pack(pady=5)
        self.key_entry = ttk.Entry(self.text_frame, width=50)
        self.key_entry.pack(pady=5)
        
        btn_frame = ttk.Frame(self.text_frame)
        ttk.Button(btn_frame, text="Encrypt", command=self.encrypt_text).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="Decrypt", command=self.decrypt_text).pack(side=tk.LEFT, padx=5)
        btn_frame.pack(pady=10)
        
        ttk.Label(self.text_frame, text="Step-by-step Output:").pack(pady=5)
        self.text_output = tk.Text(self.text_frame, height=25, width=85)
        self.text_output.pack(pady=5)
    
    def create_image_tab(self):
        ttk.Label(self.image_frame, text="Select Image:").pack(pady=5)
        self.image_path = tk.StringVar()
        ttk.Entry(self.image_frame, textvariable=self.image_path, width=50).pack(pady=5)
        ttk.Button(self.image_frame, text="Browse", command=self.browse_image).pack(pady=5)
        
        self.image_preview = ttk.Label(self.image_frame)
        self.image_preview.pack(pady=10)
        
        ttk.Label(self.image_frame, text="Encryption Key (32 bytes):").pack(pady=5)
        self.img_key_entry = ttk.Entry(self.image_frame, width=50)
        self.img_key_entry.pack(pady=5)
        
        btn_frame = ttk.Frame(self.image_frame)
        ttk.Button(btn_frame, text="Encrypt", command=self.encrypt_image).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="Decrypt", command=self.decrypt_image).pack(side=tk.LEFT, padx=5)
        btn_frame.pack(pady=10)
    
    def setup_layout(self):
        self.notebook.pack(expand=True, fill='both', padx=10, pady=10)
    
    # --- Enhanced Text Encryption/Decryption with Round Table ---
    def encrypt_text(self):
        try:
            self.text_output.delete("1.0", tk.END)
            plaintext = self.text_input.get("1.0", tk.END).strip()
            key = self.key_entry.get().encode()
            if len(key) != 32:
                raise ValueError("Key must be 32 bytes (256 bits)")
            
            # AES-256 has 14 rounds
            rounds = 14
            self.text_output.insert(tk.END, "🔒 AES-256 Encryption Rounds:\n\n")
            table = (
                "| Round | SubBytes | ShiftRows | MixColumns | AddRoundKey |\n"
                "|-------|----------|-----------|------------|-------------|\n"
            )
            for rnd in range(1, rounds+1):
                if rnd == rounds:  # Last round omits MixColumns
                    table += f"| {rnd:<5}|   ✔    |    ✔    |     ✖     |     ✔     |\n"
                else:
                    table += f"| {rnd:<5}|   ✔    |    ✔    |     ✔     |     ✔     |\n"
            self.text_output.insert(tk.END, table + "\n")

            for rnd in range(1, 4):  # Show first 3 rounds as example
                self.text_output.insert(tk.END, f"\n--- Round {rnd} ---\n")
                self.text_output.insert(tk.END, "1. SubBytes: Each byte substituted using S-box\n")
                self.text_output.insert(tk.END, "2. ShiftRows: Rows shifted by offsets\n")
                if rnd != rounds:
                    self.text_output.insert(tk.END, "3. MixColumns: Columns mixed\n")
                self.text_output.insert(tk.END, "4. AddRoundKey: XOR with round key\n")

            self.text_output.insert(tk.END, "\n--- Actual Encryption Steps ---\n")
            self.text_output.insert(tk.END, f"Step 1: Original Text: {plaintext}\n\n")
            self.text_output.insert(tk.END, f"Step 2: Encryption Key (32 bytes): {key}\n")
            self.text_output.insert(tk.END, f"Key Length: {len(key)} bytes\n\n")
            
            iv, ciphertext = self.aes_encrypt(plaintext.encode(), key)
            self.text_output.insert(tk.END, f"Step 3: Generated IV (Initialization Vector):\n{base64.b64encode(iv).decode()}\n\n")
            self.text_output.insert(tk.END, f"Step 4: Encrypted Text (Base64):\n{ciphertext.decode()}\n\n")
            
            result = f"IV:{base64.b64encode(iv).decode()}\n{ciphertext.decode()}"
            self.text_output.insert(tk.END, "✅ Final Encrypted Result (copy and save if needed):\n" + result)
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def decrypt_text(self):
        try:
            self.text_output.delete("1.0", tk.END)
            self.text_output.insert(tk.END, "🔓 Decryption Process:\n")
            data = self.text_input.get("1.0", tk.END).strip()
            iv_b64, ciphertext = data.split('\n', 1)
            self.text_output.insert(tk.END, f"Step 1: Extracted IV:\n{iv_b64}\n\n")
            self.text_output.insert(tk.END, f"Step 2: Encrypted Text:\n{ciphertext}\n\n")
            iv = base64.b64decode(iv_b64.split(':')[1])
            key = self.key_entry.get().encode()
            self.text_output.insert(tk.END, f"Step 3: Decryption Key: {key}\n")
            self.text_output.insert(tk.END, f"Key Length: {len(key)} bytes\n\n")
            plaintext = self.aes_decrypt(ciphertext.encode(), key, iv)
            self.text_output.insert(tk.END, "✅ Decrypted Text:\n" + plaintext.decode())
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def aes_encrypt(self, data, key):
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(data) + padder.finalize()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        return iv, base64.b64encode(ciphertext)
    
    def aes_decrypt(self, data, key, iv):
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        ciphertext = base64.b64decode(data)
        decrypted = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(decrypted) + unpadder.finalize()
    
    # Image Handling Methods
    def browse_image(self):
        path = filedialog.askopenfilename(filetypes=[("Image Files", "*.png *.jpg *.jpeg")])
        if path:
            self.image_path.set(path)
            self.show_image_preview(path)
    
    def show_image_preview(self, path):
        try:
            img = Image.open(path)
            img.thumbnail((300, 300))
            photo = ImageTk.PhotoImage(img)
            self.image_preview.configure(image=photo)
            self.image_preview.image = photo
        except Exception:
            self.image_preview.configure(text="Cannot preview image.")

    def encrypt_image(self):
        try:
            input_path = self.image_path.get()
            output_path = filedialog.asksaveasfilename(defaultextension=".enc")
            key = self.img_key_entry.get().encode()
            if len(key) != 32:
                raise ValueError("Key must be 32 bytes (256 bits)")
            with open(input_path, 'rb') as f:
                image_data = f.read()
            messagebox.showinfo("Step 1", f"📷 Read image data\nSize: {len(image_data)} bytes")
            iv, encrypted_data = self.aes_encrypt(image_data, key)
            messagebox.showinfo("Step 2", 
                f"🔑 Encryption Details:\n"
                f"IV (Base64): {base64.b64encode(iv).decode()}\n"
                f"Encrypted Size: {len(encrypted_data)} bytes")
            with open(output_path, 'wb') as f:
                f.write(iv + encrypted_data)
            messagebox.showinfo("Step 3", f"💾 Saved encrypted image to:\n{output_path}")
            messagebox.showinfo("Success", "✅ Image encrypted successfully!")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def decrypt_image(self):
        try:
            input_path = filedialog.askopenfilename(filetypes=[("Encrypted Files", "*.enc")])
            output_path = filedialog.asksaveasfilename(defaultextension=".png")
            key = self.img_key_entry.get().encode()
            with open(input_path, 'rb') as f:
                data = f.read()
            messagebox.showinfo("Step 1", f"📁 Read encrypted file\nSize: {len(data)} bytes")
            iv = data[:16]
            encrypted_data = data[16:]
            messagebox.showinfo("Step 2",
                f"🔍 Extracted Components:\n"
                f"IV (Base64): {base64.b64encode(iv).decode()}\n"
                f"Encrypted Data Size: {len(encrypted_data)} bytes")
            decrypted_data = self.aes_decrypt(encrypted_data, key, iv)
            messagebox.showinfo("Step 3", f"🔓 Decrypted Data Size: {len(decrypted_data)} bytes")
            with open(output_path, 'wb') as f:
                f.write(decrypted_data)
            self.show_image_preview(output_path)
            messagebox.showinfo("Success", "✅ Image decrypted successfully!")
        except Exception as e:
            messagebox.showerror("Error", str(e))

if __name__ == "__main__":
    root = tk.Tk()
    app = AESApp(root)
    root.mainloop()
