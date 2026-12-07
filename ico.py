from PIL import Image

img = Image.open("app_icon.png").convert("RGBA")
img.save(
    "icon.ico",
    format="ICO",
    sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
)
