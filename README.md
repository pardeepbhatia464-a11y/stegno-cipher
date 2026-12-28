# stegno-cipher
🚀 Features

Text Hiding: Hide secret messages inside images.

File Hiding: Embed files inside cover images.

Encryption: AES-256-GCM authenticated encryption when the cryptography library is installed.

Password Protection: Password-based key derivation using Scrypt.

Data Compression: Zlib compression to reduce payload size.

Randomized LSB: Password-based randomized pixel selection.

Image Quality Analysis: Calculate PSNR (Peak Signal-to-Noise Ratio).

Forensic Analysis: Visualize LSB patterns in RGB channels.

Modern GUI: Dark-themed interface using CustomTkinter.

🛠️ Technologies Used

Python

CustomTkinter

Tkinter

NumPy

Pillow (PIL)

Cryptography

Hashlib

Zlib

📋 Requirements

Python 3.9 or higher

Windows, Linux, or macOS with a graphical desktop environment.

⚙️ Installation

Step 1: Clone the repository

git clone YOUR_GITHUB_REPOSITORY_URL

Step 2: Open the project directory

cd CipherStego

Step 3: Install dependencies

pip install customtkinter pillow numpy cryptography

Step 4: Run the application

python stego.py

📖 How to Use

1. Encode – Hide Secret Data

Open the application.

Select the ENCODE tab.

Load a cover image.

Enter your secret message or select a file.

Enter an encryption password.

Enable compression and randomized LSB if required.

Click ENCODE & SAVE.

Save the generated stego image as PNG.

2. Decode – Extract Secret Data

Open the DECODE tab.

Load the stego image.

Enter the correct password.

Click DECODE.

View the extracted message or save the recovered file.

3. Forensic Analysis

Open FORENSIC ANALYSIS.

Load an image.

Select Composite LSB Noise or an individual RGB channel.

Examine the Least Significant Bit patterns.
