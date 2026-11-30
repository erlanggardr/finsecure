import datetime, uuid
from io import BytesIO
from types import SimpleNamespace
from reportlab.pdfgen import canvas

def make_pdf():
    b = BytesIO()
    c = canvas.Canvas(b)
    c.drawString(100, 750, "TEST")
    c.save()
    return b.getvalue()

if __name__  == "__main__":
    pdf = make_pdf()
    print(pdf)