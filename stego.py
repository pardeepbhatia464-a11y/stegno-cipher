import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox
from PIL import Image, ImageTk, ImageOps
import numpy as np
import threading
import hashlib
import os
import sys
import time
import zlib
import struct
import math
import secrets

# Try to import professional crypto library
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

# ==========================================
# CONFIGURATION & THEME
# ==========================================
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("dark-blue")

COLORS = {
    "bg": "#1a1a1a",
    "panel": "#2b2b2b",
    "accent": "#3B8ED0",
    "success": "#2CC985",
    "warning": "#E5B800",
    "danger": "#E04F5F",
    "text": "#EBEBEB",
    "text_dim": "#A0A0A0",
    "border": "#404040"
}

# ==========================================
# PROFESSIONAL LOGIC ENGINE
# ==========================================

class SecurityEngine:
    """Handles Encryption (AES-GCM) and Key Derivation (Scrypt)."""
    
    @staticmethod
    def derive_key(password: str, salt: bytes) -> bytes:
        if HAS_CRYPTO:
            # Professional Scrypt KDF
            kdf = Scrypt(
                salt=salt,
                length=32,
                n=2**14,
                r=8,
                p=1,
            )
            return kdf.derive(password.encode())
        else:
            # Fallback PBKDF2
            return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)

    @staticmethod
    def encrypt(data: bytes, password: str) -> bytes:
        salt = os.urandom(16)
        key = SecurityEngine.derive_key(password, salt)
        
        if HAS_CRYPTO:
            # AES-256 GCM (Authenticated Encryption)
            aesgcm = AESGCM(key)
            nonce = os.urandom(12)
            ciphertext = aesgcm.encrypt(nonce, data, None)
            # Layout: [Salt 16][Nonce 12][Ciphertext + Tag]
            return salt + nonce + ciphertext
        else:
            # Fallback Stream Cipher
            nonce = os.urandom(12) # Dummy nonce for layout compatibility
            # Simple XOR stream for fallback (educational only)
            enc_data = bytearray(data)
            stream_key = hashlib.sha256(key + nonce).digest()
            for i in range(len(enc_data)):
                enc_data[i] ^= stream_key[i % 32]
            return salt + nonce + bytes(enc_data)

    @staticmethod
    def decrypt(blob: bytes, password: str) -> bytes:
        if len(blob) < 28:
            raise ValueError("Data too short to contain secure payload.")
            
        salt = blob[:16]
        nonce = blob[16:28]
        ciphertext = blob[28:]
        
        key = SecurityEngine.derive_key(password, salt)
        
        if HAS_CRYPTO:
            try:
                aesgcm = AESGCM(key)
                return aesgcm.decrypt(nonce, ciphertext, None)
            except Exception:
                raise ValueError("Decryption failed. Wrong password or corrupted data.")
        else:
            # Fallback
            dec_data = bytearray(ciphertext)
            stream_key = hashlib.sha256(key + nonce).digest()
            for i in range(len(dec_data)):
                dec_data[i] ^= stream_key[i % 32]
            return bytes(dec_data)

class StegoEngine:
    @staticmethod
    def calculate_psnr(original_img: Image.Image, stego_img: Image.Image) -> float:
        """Calculates Peak Signal-to-Noise Ratio (Image Quality Metric)."""
        arr1 = np.asarray(original_img).astype(np.float64)
        arr2 = np.asarray(stego_img).astype(np.float64)
        
        mse = np.mean((arr1 - arr2) ** 2)
        if mse == 0:
            return 100.0  # Infinite quality (identical images)
        
        max_pixel = 255.0
        psnr = 20 * math.log10(max_pixel / math.sqrt(mse))
        return psnr

    @staticmethod
    def get_pixel_indices(shape, password: str, randomize: bool) -> np.ndarray:
        """Generates pixel indices. Either sequential or PRNG-shuffled."""
        total_pixels = shape[0] * shape[1] * shape[2]
        indices = np.arange(total_pixels)
        
        if randomize:
            # Seeding PRNG with password hash ensures the receiver 
            # can generate the exact same "random" shuffle.
            seed = int(hashlib.sha256(password.encode()).hexdigest(), 16) % (2**32)
            rng = np.random.RandomState(seed)
            rng.shuffle(indices)
            
        return indices

    @staticmethod
    def embed(img: Image.Image, data: bytes, password: str, 
              compress: bool = True, randomize: bool = True, 
              progress_cb=None) -> tuple:
        
        # 1. Compress
        if compress:
            data = zlib.compress(data)
        
        # 2. Encrypt (AES-256)
        encrypted_data = SecurityEngine.encrypt(data, password)
        
        # 3. Header: [Flags(1)][Length(4)]
        # Flags: bit 0 = compression, bit 1 = randomization
        flags = 0
        if compress: flags |= 1
        if randomize: flags |= 2
        
        header = struct.pack(">BI", flags, len(encrypted_data))
        payload = header + encrypted_data
        
        # 4. Check Capacity
        arr = np.asarray(img).astype(np.uint8)
        flat = arr.reshape(-1)
        
        if len(payload) * 8 > flat.size:
             raise ValueError(f"Payload too large. Need {len(payload)} bytes.")

        if progress_cb: progress_cb(0.3)

        # 5. Bit Conversion
        payload_arr = np.frombuffer(payload, dtype=np.uint8)
        bits = np.unpackbits(payload_arr)
        
        # 6. Embedding Strategy (Randomized vs Sequential)
        indices = StegoEngine.get_pixel_indices(arr.shape, password, randomize)
        
        # We only need the first N indices where N is bit length
        target_indices = indices[:bits.size]
        
        # 7. Apply Bits (Vectorized)
        flat_mod = flat.copy()
        flat_mod[target_indices] = (flat_mod[target_indices] & 0xFE) | bits
        
        if progress_cb: progress_cb(0.8)

        # 8. Reconstruct
        arr_mod = flat_mod.reshape(arr.shape)
        stego_img = Image.fromarray(arr_mod, mode="RGB")
        
        # 9. Calculate Quality
        psnr = StegoEngine.calculate_psnr(img, stego_img)
        
        if progress_cb: progress_cb(1.0)
        
        return stego_img, psnr

    @staticmethod
    def extract(img: Image.Image, password: str, progress_cb=None) -> bytes:
        arr = np.asarray(img).astype(np.uint8)
        flat = arr.reshape(-1)
        
        attempts = [True, False] # Try Random, then Sequential
        
        for use_random in attempts:
            indices = StegoEngine.get_pixel_indices(arr.shape, password, use_random)
            
            # Read Header Bits (5 bytes = 40 bits)
            header_indices = indices[:40]
            header_bits = (flat[header_indices] & 1).astype(np.uint8)
            header_bytes = np.packbits(header_bits)
            
            flags, length = struct.unpack(">BI", header_bytes.tobytes())
            
            # Sanity Check
            if length < (flat.size // 8) and length > 0:
                flag_random = (flags & 2) != 0
                if flag_random == use_random:
                    break
        else:
            raise ValueError("Could not detect valid steganography data with this password.")

        is_compressed = (flags & 1) != 0
        
        if progress_cb: progress_cb(0.2)

        # Extract Payload
        total_bits = 40 + (length * 8)
        payload_indices = indices[40:total_bits]
        payload_bits = (flat[payload_indices] & 1).astype(np.uint8)
        payload_encrypted = np.packbits(payload_bits).tobytes()

        if progress_cb: progress_cb(0.5)

        # Decrypt
        decrypted = SecurityEngine.decrypt(payload_encrypted, password)

        # Decompress
        if is_compressed:
            decrypted = zlib.decompress(decrypted)
            
        if progress_cb: progress_cb(1.0)
        return decrypted
    
    @staticmethod
    def analyze_lsb(img: Image.Image, channel: int = -1) -> Image.Image:
        """
        Visualizes the Least Significant Bits (LSB) of the image.
        channel: -1 for all channels, 0=R, 1=G, 2=B
        """
        arr = np.asarray(img).astype(np.uint8)
        
        if channel >= 0:
            # Extract specific channel
            c_arr = arr[:, :, channel]
            # Isolate LSB and scale to 255 (visible noise)
            lsb_arr = (c_arr & 1) * 255
            return Image.fromarray(lsb_arr, mode="L")
        else:
            # Extract all channels
            lsb_arr = (arr & 1) * 255
            return Image.fromarray(lsb_arr, mode="RGB")

# ==========================================
# CUSTOM UI COMPONENTS
# ==========================================

class ToastNotification(ctk.CTkToplevel):
    def __init__(self, parent, message, icon="info"):
        super().__init__(parent)
        self.overrideredirect(True)
        width = max(300, len(message) * 9)
        self.geometry(f"{width}x50")
        
        # Position Top Center
        x = parent.winfo_x() + (parent.winfo_width() // 2) - (width // 2)
        y = parent.winfo_y() + 60
        
        self.geometry(f"+{int(x)}+{int(y)}")
        
        color = COLORS["accent"]
        if icon == "error": color = COLORS["danger"]
        if icon == "success": color = COLORS["success"]
        
        self.configure(fg_color=color)
        
        lbl = ctk.CTkLabel(self, text=message, text_color="white", font=("Segoe UI", 12, "bold"))
        lbl.pack(expand=True, fill="both", padx=10)
        
        self.bind("<Button-1>", lambda e: self.destroy())
        lbl.bind("<Button-1>", lambda e: self.destroy())
        self.after(3500, self.destroy)

class ToolTip:
    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tip_window = None
        self.widget.bind("<Enter>", self.show_tip)
        self.widget.bind("<Leave>", self.hide_tip)

    def show_tip(self, event=None):
        if self.tip_window or not self.text: return
        x, y, _, _ = self.widget.bbox("insert")
        x = x + self.widget.winfo_rootx() + 25
        y = y + self.widget.winfo_rooty() + 25
        self.tip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{x}+{y}")
        label = tk.Label(tw, text=self.text, justify=tk.LEFT,
                       background="#ffffe0", relief=tk.SOLID, borderwidth=1,
                       font=("tahoma", "8", "normal"))
        label.pack(ipadx=1)

    def hide_tip(self, event=None):
        if self.tip_window:
            self.tip_window.destroy()
            self.tip_window = None

# ==========================================
# MAIN APPLICATION
# ==========================================

class ProStegoApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("CipherStego Pro Suite")
        self.geometry("1150x800")
        self.minsize(1000, 700)
        
        # State
        self.cover_img = None
        self.cover_path = None
        self.payload_data = None
        
        self._setup_ui()
        
        if not HAS_CRYPTO:
            self.after(1000, lambda: messagebox.showwarning("Dependency Missing", 
                "The 'cryptography' library is not installed.\n"
                "The app will use a fallback legacy encryption.\n\n"
                "For AES-256 support, install: pip install cryptography"))
    
    def _setup_ui(self):
        # 1. Header
        self.header = ctk.CTkFrame(self, height=80, corner_radius=0, fg_color=COLORS["bg"])
        self.header.pack(fill="x", side="top")
        
        title_frame = ctk.CTkFrame(self.header, fg_color="transparent")
        title_frame.pack(side="left", padx=30, pady=20)

        title = ctk.CTkLabel(title_frame, text="CipherStego Pro", font=("Segoe UI", 28, "bold"), text_color=COLORS["accent"])
        title.pack(side="left")
        
        ver_text = "Stegnography Suit" if HAS_CRYPTO else "Stegnography Suit"
        subtitle = ctk.CTkLabel(title_frame, text=ver_text, font=("Segoe UI", 13), text_color=COLORS["text_dim"])
        subtitle.pack(side="left", padx=(15, 0), pady=(8, 0))

        # 2. Tab View
        self.tabs = ctk.CTkTabview(self, anchor="nw")
        self.tabs.pack(fill="both", expand=True, padx=30, pady=(10, 30))
        
        self.tab_enc = self.tabs.add("  ENCODE  ")
        self.tab_dec = self.tabs.add("  DECODE  ")
        self.tab_analysis = self.tabs.add("  FORENSIC ANALYSIS  ")

        self._build_encode_ui(self.tab_enc)
        self._build_decode_ui(self.tab_dec)
        self._build_analysis_ui(self.tab_analysis)

        # 3. Status Bar
        self.status_bar = ctk.CTkLabel(self, text="Ready", anchor="w", fg_color=COLORS["panel"], height=30, padx=20)
        self.status_bar.pack(fill="x", side="bottom")

    def _build_encode_ui(self, parent):
        parent.columnconfigure(0, weight=1) # Controls
        parent.columnconfigure(1, weight=2) # Preview
        parent.rowconfigure(0, weight=1)

        # Left Panel (Scrollable) with margins
        controls = ctk.CTkScrollableFrame(parent, label_text="Project Configuration", corner_radius=10)
        controls.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)

        # Step 1: Image
        ctk.CTkLabel(controls, text="1. Input Source", font=("Segoe UI", 15, "bold")).pack(anchor="w", pady=(10, 8), padx=10)
        
        img_btn_frame = ctk.CTkFrame(controls, fg_color="transparent")
        img_btn_frame.pack(fill="x", pady=8, padx=10)
        
        btn_load = ctk.CTkButton(img_btn_frame, text="📂 Load Cover Image", command=self.load_cover, height=40)
        btn_load.pack(fill="x", side="left", expand=True, padx=(0, 5))
        
        btn_clear = ctk.CTkButton(img_btn_frame, text="Reset", command=self.reset_encode, height=40, width=60, fg_color=COLORS["danger"])
        btn_clear.pack(side="right")

        self.lbl_cap = ctk.CTkLabel(controls, text="Capacity: 0 KB", text_color=COLORS["text_dim"])
        self.lbl_cap.pack(anchor="w", padx=10)
        
        self.progress_cap = ctk.CTkProgressBar(controls, progress_color=COLORS["success"])
        self.progress_cap.set(0)
        self.progress_cap.pack(fill="x", pady=(5, 15), padx=10)

        # Step 2: Payload
        ctk.CTkLabel(controls, text="2. Secret Payload", font=("Segoe UI", 15, "bold")).pack(anchor="w", pady=(15, 8), padx=10)
        
        self.switch_file = ctk.CTkSwitch(controls, text="File Mode", command=self.toggle_payload_mode)
        self.switch_file.pack(anchor="w", pady=5, padx=10)
        
        self.entry_text = ctk.CTkTextbox(controls, height=120, border_color=COLORS["border"], border_width=2, corner_radius=8)
        self.entry_text.pack(fill="x", pady=8, padx=10)
        self.entry_text.bind("<KeyRelease>", self.update_capacity_bar)
        
        self.btn_file_pay = ctk.CTkButton(controls, text="Select File...", state="disabled", fg_color="transparent", border_width=2, command=self.load_payload_file, height=35)
        self.btn_file_pay.pack(fill="x", pady=8, padx=10)

        # Step 3: Security
        ctk.CTkLabel(controls, text="3. Security & Options", font=("Segoe UI", 15, "bold")).pack(anchor="w", pady=(20, 8), padx=10)
        self.entry_pass = ctk.CTkEntry(controls, placeholder_text="Encryption Password", show="•", height=40)
        self.entry_pass.pack(fill="x", pady=8, padx=10)
        
        # Pro Options
        self.switch_compress = ctk.CTkSwitch(controls, text="Zlib Compression")
        self.switch_compress.select()
        self.switch_compress.pack(anchor="w", pady=8, padx=10)
        
        self.switch_random = ctk.CTkSwitch(controls, text="Randomized LSB (Anti-Forensics)")
        self.switch_random.select()
        self.switch_random.pack(anchor="w", pady=8, padx=10)
        ToolTip(self.switch_random, "Scatters bits randomly across the image based on password hash.\nMakes detection nearly impossible.")

        # Action
        self.btn_encode = ctk.CTkButton(controls, text="🔒 ENCODE & SAVE", height=50, font=("Segoe UI", 15, "bold"), fg_color=COLORS["accent"], command=self.start_encode)
        self.btn_encode.pack(fill="x", pady=(30, 15), padx=10)
        
        self.prog_enc = ctk.CTkProgressBar(controls, mode="determinate")
        self.prog_enc.set(0)
        self.prog_enc.pack(fill="x", padx=10, pady=(0, 20))

        # Right Panel (Preview) with margins and border
        preview_frame = ctk.CTkFrame(parent, fg_color=COLORS["bg"], border_color=COLORS["border"], border_width=2, corner_radius=10)
        preview_frame.grid(row=0, column=1, sticky="nsew", padx=(0, 20), pady=20)
        
        self.lbl_preview = ctk.CTkLabel(preview_frame, text="[No Image Loaded]", text_color=COLORS["text_dim"])
        self.lbl_preview.pack(expand=True, fill="both", padx=20, pady=20)

    def _build_decode_ui(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        parent.rowconfigure(0, weight=1)

        # Left Panel with margins
        controls = ctk.CTkFrame(parent, corner_radius=10)
        controls.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)

        ctk.CTkLabel(controls, text="Decryption Inputs", font=("Segoe UI", 18, "bold")).pack(anchor="w", padx=30, pady=(30, 20))
        
        ctk.CTkButton(controls, text="📂 Load Stego Image", command=self.load_stego, height=45).pack(fill="x", padx=30, pady=15)
        self.lbl_stego_info = ctk.CTkLabel(controls, text="No image selected", text_color=COLORS["text_dim"])
        self.lbl_stego_info.pack(padx=30, pady=(0, 20))

        ctk.CTkLabel(controls, text="Password:", anchor="w").pack(fill="x", padx=30, pady=(20, 8))
        self.entry_dec_pass = ctk.CTkEntry(controls, show="•", height=45)
        self.entry_dec_pass.pack(fill="x", padx=30)

        self.btn_decode = ctk.CTkButton(controls, text="🔓 DECODE", height=55, fg_color=COLORS["success"], command=self.start_decode, font=("Segoe UI", 15, "bold"))
        self.btn_decode.pack(fill="x", padx=30, pady=40)
        
        self.prog_dec = ctk.CTkProgressBar(controls)
        self.prog_dec.set(0)
        self.prog_dec.pack(fill="x", padx=30)

        # Right Panel (Output) with margins
        self.txt_output = ctk.CTkTextbox(parent, font=("Consolas", 13), border_width=2, border_color=COLORS["border"], corner_radius=10)
        self.txt_output.grid(row=0, column=1, sticky="nsew", padx=(0, 20), pady=20)
        self.txt_output.insert("1.0", "Waiting for decoded data...")

    def _build_analysis_ui(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=3)
        parent.rowconfigure(0, weight=1)
        
        # --- Sidebar Tools ---
        tools = ctk.CTkFrame(parent, corner_radius=10)
        tools.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        
        ctk.CTkLabel(tools, text="Forensic Tools", font=("Segoe UI", 18, "bold"), text_color=COLORS["accent"]).pack(pady=(30, 15))
        
        ctk.CTkButton(tools, text="📂 Load Image", command=self.load_analysis_img, height=45).pack(fill="x", padx=25, pady=15)
        
        ctk.CTkLabel(tools, text="Visualizers", font=("Segoe UI", 15, "bold")).pack(anchor="w", padx=25, pady=(30, 10))
        
        # Analysis Buttons with spacing
        ctk.CTkButton(tools, text="👁️ Composite LSB Noise", command=lambda: self.run_analysis(-1), fg_color=COLORS["panel"], border_width=1, border_color=COLORS["accent"], height=35).pack(fill="x", padx=25, pady=8)
        ctk.CTkButton(tools, text="🔴 Red Channel LSB", command=lambda: self.run_analysis(0), fg_color=COLORS["panel"], border_width=1, border_color="#E04F5F", height=35).pack(fill="x", padx=25, pady=8)
        ctk.CTkButton(tools, text="🟢 Green Channel LSB", command=lambda: self.run_analysis(1), fg_color=COLORS["panel"], border_width=1, border_color="#2CC985", height=35).pack(fill="x", padx=25, pady=8)
        ctk.CTkButton(tools, text="🔵 Blue Channel LSB", command=lambda: self.run_analysis(2), fg_color=COLORS["panel"], border_width=1, border_color="#3B8ED0", height=35).pack(fill="x", padx=25, pady=8)
        
        ctk.CTkButton(tools, text="🔄 Reset View", command=self.reset_analysis_view, fg_color="transparent", border_width=1, height=35).pack(fill="x", padx=25, pady=(30, 20))

        # --- Viewport ---
        view_frame = ctk.CTkFrame(parent, fg_color="#000", border_color=COLORS["border"], border_width=2, corner_radius=10)
        view_frame.grid(row=0, column=1, sticky="nsew", padx=(0, 20), pady=20)
        
        self.lbl_analysis_view = ctk.CTkLabel(view_frame, text="[Load an image to start forensics]", text_color=COLORS["text_dim"])
        self.lbl_analysis_view.pack(expand=True, fill="both", padx=20, pady=20)

    # ==========================================
    # LOGIC HANDLERS
    # ==========================================

    def load_cover(self):
        path = filedialog.askopenfilename(filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp")])
        if path:
            self.cover_path = path
            try:
                self.cover_img = Image.open(path).convert("RGB")
                self._update_preview(self.lbl_preview, self.cover_img)
                
                # Update Capacity Info
                w, h = self.cover_img.size
                cap_bytes = (w * h * 3) // 8
                self.lbl_cap.configure(text=f"Resolution: {w}x{h} | Max Capacity: {cap_bytes / 1024:.1f} KB")
                self.update_capacity_bar()
                ToastNotification(self, "Cover Image Loaded", "success")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to load image: {e}")

    def reset_encode(self):
        self.cover_img = None
        self.cover_path = None
        self.payload_data = None
        
        self.lbl_preview.configure(image=None, text="[No Image Loaded]")
        self.lbl_cap.configure(text="Capacity: 0 KB", text_color=COLORS["text_dim"])
        self.progress_cap.set(0)
        self.entry_text.delete("1.0", "end")
        self.entry_pass.delete(0, "end")
        self.prog_enc.set(0)
        
        # Reset switch and button states
        if self.switch_file.get() == 1:
            self.switch_file.toggle()
        self.toggle_payload_mode()
        
        ToastNotification(self, "Inputs Reset")

    def toggle_payload_mode(self):
        if self.switch_file.get() == 1:
            self.entry_text.configure(state="disabled", fg_color=COLORS["panel"])
            self.btn_file_pay.configure(state="normal", fg_color=COLORS["accent"])
        else:
            self.entry_text.configure(state="normal", fg_color=COLORS["bg"])
            self.btn_file_pay.configure(state="disabled", fg_color="transparent")
            self.payload_data = None
            self.btn_file_pay.configure(text="Select File...")

    def load_payload_file(self):
        path = filedialog.askopenfilename()
        if path:
            with open(path, "rb") as f:
                self.payload_data = f.read()
            self.btn_file_pay.configure(text=f"File: {os.path.basename(path)}")
            self.update_capacity_bar()

    def update_capacity_bar(self, event=None):
        if not self.cover_img: return
        
        size = 0
        if self.switch_file.get() == 1:
            if self.payload_data: size = len(self.payload_data)
        else:
            size = len(self.entry_text.get("1.0", "end-1c").encode('utf-8'))
            
        w, h = self.cover_img.size
        max_cap = (w * h * 3) // 8
        ratio = size / max_cap if max_cap > 0 else 0
        
        self.progress_cap.set(min(ratio, 1.0))
        
        if ratio > 1.0:
            self.progress_cap.configure(progress_color=COLORS["danger"])
            self.lbl_cap.configure(text_color=COLORS["danger"], text=f"OVERFLOW: {int(ratio*100)}%")
        else:
            self.progress_cap.configure(progress_color=COLORS["success"])
            self.lbl_cap.configure(text_color=COLORS["text_dim"], text=f"Used: {size} / {max_cap} bytes ({int(ratio*100)}%)")

    def _update_preview(self, label, img):
        # Define a fixed bounding box for previews
        MAX_W = 580
        MAX_H = 450
        
        # Calculate scaling factor
        width_ratio = MAX_W / img.width
        height_ratio = MAX_H / img.height
        scale_factor = min(width_ratio, height_ratio)
        
        # Calculate new dimensions
        new_w = int(img.width * scale_factor)
        new_h = int(img.height * scale_factor)
        
        # Resize high-quality
        img_resized = img.copy().resize((new_w, new_h), Image.Resampling.LANCZOS)
        
        # Create and KEEP REFERENCE to prevent garbage collection
        ctk_img = ctk.CTkImage(light_image=img_resized, dark_image=img_resized, size=(new_w, new_h))
        label.configure(image=ctk_img, text="")
        label.image = ctk_img  # <--- CRITICAL FIX

    def start_encode(self):
        if not self.cover_img: 
            ToastNotification(self, "No Image Selected", "error")
            return
        
        password = self.entry_pass.get()
        if not password:
            ToastNotification(self, "Password Required", "error")
            return

        # Get Data
        data = b""
        if self.switch_file.get() == 1:
            if not self.payload_data: return
            data = self.payload_data
        else:
            data = self.entry_text.get("1.0", "end-1c").encode('utf-8')

        if len(data) == 0: return

        save_path = filedialog.asksaveasfilename(defaultextension=".png", filetypes=[("PNG", "*.png")])
        if not save_path: return

        self.btn_encode.configure(state="disabled", text="ENCODING...")
        self.prog_enc.set(0)
        
        def run():
            try:
                def cb(v): self.prog_enc.set(v)
                
                new_img, psnr = StegoEngine.embed(
                    self.cover_img, data, password, 
                    compress=self.switch_compress.get(), 
                    randomize=self.switch_random.get(),
                    progress_cb=cb
                )
                new_img.save(save_path)
                
                msg = f"Encoding Successful!\nQuality (PSNR): {psnr:.2f} dB"
                if psnr > 40: msg += " (Excellent/Invisible)"
                else: msg += " (Visible Artifacts)"
                
                self.after(0, lambda: messagebox.showinfo("Report", msg))
                self.after(0, lambda: ToastNotification(self, "Saved Successfully", "success"))
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Error", str(e)))
            finally:
                self.after(0, lambda: self.btn_encode.configure(state="normal", text="🔒 ENCODE & SAVE"))

        threading.Thread(target=run, daemon=True).start()

    # --- Decode Logic ---
    def load_stego(self):
        path = filedialog.askopenfilename()
        if path:
            self.stego_path = path
            self.stego_img = Image.open(path).convert("RGB")
            self.lbl_stego_info.configure(text=os.path.basename(path))
            ToastNotification(self, "Stego Image Loaded")

    def start_decode(self):
        if not hasattr(self, 'stego_img'): return
        pwd = self.entry_dec_pass.get()
        if not pwd: return

        self.btn_decode.configure(state="disabled", text="DECRYPTING...")
        self.txt_output.delete("1.0", "end")
        self.prog_dec.set(0)
        
        def run():
            try:
                def cb(v): self.prog_dec.set(v)
                data = StegoEngine.extract(self.stego_img, pwd, cb)
                
                try:
                    text = data.decode('utf-8')
                    self.after(0, lambda: self.txt_output.insert("1.0", text))
                except:
                    self.after(0, lambda: self._handle_binary_save(data))
                
                self.after(0, lambda: ToastNotification(self, "Decryption Complete", "success"))
            except Exception as e:
                self.after(0, lambda: self.txt_output.insert("1.0", f"Error: {str(e)}"))
                self.after(0, lambda: ToastNotification(self, "Decryption Failed", "error"))
            finally:
                self.after(0, lambda: self.btn_decode.configure(state="normal", text="🔓 DECODE"))
        
        threading.Thread(target=run, daemon=True).start()

    def _handle_binary_save(self, data):
        self.txt_output.insert("1.0", f"<Binary Data detected: {len(data)} bytes>\nCheck your downloads folder or save manually.")
        res = messagebox.askyesno("Binary Detected", "Content appears to be a file. Save it?")
        if res:
            path = filedialog.asksaveasfilename()
            if path:
                with open(path, "wb") as f:
                    f.write(data)

    # --- Analysis Logic ---
    def load_analysis_img(self):
        path = filedialog.askopenfilename(filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp")])
        if path:
            self.analysis_img = Image.open(path).convert("RGB")
            self._update_preview(self.lbl_analysis_view, self.analysis_img)
            ToastNotification(self, "Analysis Image Loaded")

    def reset_analysis_view(self):
        if hasattr(self, 'analysis_img'):
            self._update_preview(self.lbl_analysis_view, self.analysis_img)

    def run_analysis(self, channel):
        if not hasattr(self, 'analysis_img'): return
        
        # -1 = All, 0=R, 1=G, 2=B
        noise_map = StegoEngine.analyze_lsb(self.analysis_img, channel)
        self._update_preview(self.lbl_analysis_view, noise_map)
        ToastNotification(self, "Analyzing LSB Plane...")

if __name__ == "__main__":
    app = ProStegoApp()
    app.mainloop()