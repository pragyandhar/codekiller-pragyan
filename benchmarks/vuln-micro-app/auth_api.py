"""Synthetic benchmark fixture B1: 1-of-4 FastAPI Auth & Tenant Outlier."""
from fastapi import APIRouter, Depends

router = APIRouter()


def get_current_user():
    return {"id": "u1", "tenant_id": "t1"}


@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: str, user=Depends(get_current_user)):
    return {"invoice_id": invoice_id, "tenant_id": user["tenant_id"]}


@router.post("/invoices/{invoice_id}/void")
def void_invoice(invoice_id: str, user=Depends(get_current_user)):
    return {"voided": invoice_id, "tenant_id": user["tenant_id"]}


@router.delete("/invoices/{invoice_id}")
def delete_invoice(invoice_id: str, user=Depends(get_current_user)):
    return {"deleted": invoice_id, "tenant_id": user["tenant_id"]}


# PLANTED B1: Missing Depends(get_current_user) AND missing tenant_id scoping!
@router.get("/invoices/{invoice_id}/export")
def export_invoice(invoice_id: str):
    return {"csv": f"id,{invoice_id}"}
