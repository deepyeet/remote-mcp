"""Document worker engines (U2.4: OCR, PDF/A, receipt KV).

Engine modules are imported only inside the per-request child process
(or by the OCRmyPDF plugin subprocess); the supervisor never imports
them. Each engine fails closed with its own exception types, which
worker/ops/ocr.py maps onto frozen v1 StructuredError codes.
"""
