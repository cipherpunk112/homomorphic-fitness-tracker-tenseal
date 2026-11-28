"""Small excerpts of the data exchanged with the Cloud Server."""
from datetime import timedelta

from fastapi import HTTPException

from common.protocol import MAX_CIPHERTEXT_BYTES, decode, valid_week_start


def ciphertext_info(raw: bytes, encoded: str) -> dict:
    return {
        "preview": f"{encoded[:36]}…{encoded[-12:]}",
        "bytes": len(raw),
    }


def read_encrypted_week(cloud, user_id, week_start):
    if not valid_week_start(week_start):
        raise HTTPException(422, "Use a Monday followed by six valid calendar dates")
    week_end = week_start + timedelta(days=6)
    week = cloud.weekly(user_id, week_start)
    days = [day for subtotal in week.subtotals for day in subtotal.days]
    versions = {subtotal.version for subtotal in week.subtotals}
    if (week.week_start != week_start or len(days) != len(set(days))
            or len(versions) != len(week.subtotals)
            or any(not week_start <= day <= week_end for day in days)):
        raise HTTPException(502, "Cloud returned inconsistent weekly dates or versions")

    try:
        groups = [
            (subtotal, decode(subtotal.ciphertext, maximum=MAX_CIPHERTEXT_BYTES))
            for subtotal in week.subtotals
        ]
    except ValueError as error:
        raise HTTPException(502, "Cloud returned an invalid encrypted subtotal") from error
    return sorted(days), groups


def week_info(week_start, days, groups) -> dict:
    return {
        "week_start": week_start,
        "days": days,
        "days_logged": len(days),
        "encrypted_subtotals": [
            {
                "version": subtotal.version,
                "days_logged": len(subtotal.days),
                **ciphertext_info(raw, subtotal.ciphertext),
            }
            for subtotal, raw in groups
        ],
    }
