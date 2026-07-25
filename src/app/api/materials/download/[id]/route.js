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
    { route: "material-download", rateLimit: { limit: 60, windowMs: 60_000 } },
    async () => {
      try {
        const { id } = await params;
        if (!id || !ObjectId.isValid(id)) {
          auditLog({ event: "download_invalid_id", route: "material-download", method: "GET", status: 400, materialId: id });
          return NextResponse.json({ error: "Invalid material ID" }, { status: 400 });
        }

        const user = await getUserFromCookie(req);
        if (!user) {
          auditLog({ event: "download_auth_failed", route: "material-download", method: "GET", status: 401 });
          return NextResponse.json({ error: "Authentication required" }, { status: 401 });
        }

        const userAddress = normalizeBuyerAddress(user.walletAddress || user.address || user.id);
        if (!userAddress) {
          auditLog({ event: "download_no_address", route: "material-download", method: "GET", status: 400, actor: user.sub });
          return NextResponse.json({ error: "No wallet address on account" }, { status: 400 });
        }

        const db = await getDb();
        const material = await db
          .collection("materials")
          .findOne({ _id: new ObjectId(id) });

        if (!material) {
          auditLog({ event: "download_not_found", route: "material-download", method: "GET", status: 404, materialId: id });
          return NextResponse.json({ error: "Material not found" }, { status: 404 });
        }

        const isOwner =
          normalizeBuyerAddress(material.userAddress) === userAddress ||
          normalizeBuyerAddress(material.ownerAddress) === userAddress;

        let hasAccess = isOwner;
        let accessSource = "owner";

        if (!hasAccess) {
          const price = Number(material.price || 0);
          if (price <= 0 && material.visibility === "public") {
            hasAccess = true;
            accessSource = "free-public";
          } else {
            const entitlement = await verifyEntitlement(id, userAddress);
            hasAccess = entitlement.hasAccess;
            accessSource = entitlement.source;
          }
        }

        if (!hasAccess) {
          auditLog({
            event: "download_access_denied",
            route: "material-download",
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

        // Entitlement is verified above; from here on we're releasing
        // content. deliverMaterialContent resolves the material's key
        // envelope, unwraps its decryption key, verifies ciphertext
        // integrity, and streams plaintext back (honoring Range requests)
        // — the wallet/entitlement check above is what "authorized" means
        // for the purposes of this call.
        return deliverMaterialContent({
          db,
          request: req,
          material,
          materialId: id,
          buyerAddress: userAddress,
          accessSource,
          route: "material-download",
        });
      } catch (err) {
        auditLog({ event: "download_error", route: "material-download", method: "GET", status: 500, reason: err?.message });
        return NextResponse.json({ error: "Internal server error" }, { status: 500 });
      }
    }
  );
}
