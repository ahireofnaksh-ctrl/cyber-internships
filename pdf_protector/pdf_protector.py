import sys
from PyPDF2 import PdfReader, PdfWriter


def protect_pdf(input_pdf: str, output_pdf: str, password: str) -> None:
    reader = PdfReader(input_pdf)
    writer = PdfWriter()

    for page in reader.pages:
        writer.add_page(page)

    writer.encrypt(password)

    with open(output_pdf, "wb") as f:
        writer.write(f)

    print(f"Protected PDF saved to: {output_pdf}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: python pdf_protector.py <input.pdf> <output.pdf> <password>")
        sys.exit(1)

    protect_pdf(sys.argv[1], sys.argv[2], sys.argv[3])

