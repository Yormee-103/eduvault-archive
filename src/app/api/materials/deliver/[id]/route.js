export const dynamic = "force-dynamic";

import { getDb } from "@/lib/mongodb";
import { NextResponse } from "next/server";
import { ObjectId } from "mongodb";
import { getUserFromCookie } from "@/lib/api/auth";
import { withApiHardening } from "@/lib/api/hardening";
import { auditLog } from "@/lib/api/audit";
import { verifyEntitlement } from "@/lib/entitlement";
import { normalizeBuyerAddress } from "@/lib/purchases/access";
import { deliverMaterialContent } from "@/lib/security/materialDelivery";

export async function GET(req, { params }) {
  return withApiHardening(
    req,
    { route: "material-deliver", rateLimit: { limit: 60, windowMs: 60_000 } },
    async () => {
      const { id } = await params;

      // ── 1. Validate material ID format ─────────────────────────────────
      if (!id || !ObjectId.isValid(id)) {
        auditLog({ event: "deliver_invalid_id", route: "material-deliver", method: "GET", status: 400, materialId: id });
        return NextResponse.json({ error: "Invalid material ID" }, { status: 400 });
      }

      // ── 2. Authenticate ────────────────────────────────────────────────
      const user = await getUserFromCookie(req);
      if (!user) {
        auditLog({ event: "deliver_auth_failed", route: "material-deliver", method: "GET", status: 401 });
        return NextResponse.json({ error: "Authentication required" }, { status: 401 });
      }

      const userAddress = normalizeBuyerAddress(user.walletAddress || user.address || user.id);
      if (!userAddress) {
        auditLog({ event: "deliver_no_address", route: "material-deliver", method: "GET", status: 400, actor: user.sub });
        return NextResponse.json({ error: "No wallet address on account" }, { status: 400 });
      }

      // ── 3. Resolve material ────────────────────────────────────────────
      const db = await getDb();
      let material;
      try {
        material = await db.collection("materials").findOne({ _id: new ObjectId(id) });
      } catch (err) {
        auditLog({ event: "deliver_db_error", route: "material-deliver", method: "GET", status: 500, materialId: id });
        return NextResponse.json({ error: "Internal server error" }, { status: 500 });
      }

      if (!material) {
        auditLog({ event: "deliver_not_found", route: "material-deliver", method: "GET", status: 404, materialId: id });
        return NextResponse.json({ error: "Material not found" }, { status: 404 });
      }

      // ── 4. Verify access ───────────────────────────────────────────────
      // Check ownership first (fast path)
      const isOwner =
        normalizeBuyerAddress(material.userAddress) === userAddress ||
        normalizeBuyerAddress(material.ownerAddress) === userAddress;

      let hasAccess = isOwner;
      let accessSource = "owner";

      if (!hasAccess) {
        // Free public materials
        const price = Number(material.price || 0);
        if (price <= 0 && material.visibility === "public") {
          hasAccess = true;
          accessSource = "free-public";
        } else {
          // Entitlement verification (cache → DB → chain)
          const entitlement = await verifyEntitlement(id, userAddress);
          hasAccess = entitlement.hasAccess;
          accessSource = entitlement.source;
        }
      }

      if (!hasAccess) {
        auditLog({
          event: "deliver_access_denied",
          route: "material-deliver",
          method: "GET",
          status: 403,
          actor: user.sub,
          walletAddress: userAddress,
          materialId: id,
        });
        return NextResponse.json(
          { error: "Access denied. You do not have permission to access this material." },
          { status: 403 }
        );
      }

      // ── 5. Release content ───────────────────────────────────────────────
      // Entitlement was verified above; deliverMaterialContent resolves the
      // material's key envelope, unwraps its decryption key, verifies
      // ciphertext integrity, and streams plaintext back (honoring Range
      // requests).
      return deliverMaterialContent({
        db,
        request: req,
        material,
        materialId: id,
        buyerAddress: userAddress,
        accessSource,
        route: "material-deliver",
      });
    }
  );
}
