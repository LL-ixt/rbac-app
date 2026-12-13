const express = require("express");
const { authenticate, requirePermission } = require("../middleware/auth");
const Permission = require("../models/Permission");
const { fail} = require("../utils/http"); 
const router = express.Router();
router.use(authenticate);

router.get("/", requirePermission("permissions:read"), async (req, res) => {
    const q = req.query;
    const filter = {};
    if (q.resource !== undefined) {
        if (typeof q.resource !== "string")
            return fail(res, 400, "INVALID_QUERY_PARAMETER", "Không hợp lệ");
            filter.resource = q.resource;
    }
    const perms = await Permission.find(filter).sort({ resource: 1, code: 1 });
    return res.json({ data: perms.map(p => (
        { 
            code: p.code, 
            resource: p.resource, 
            description: p.description 
        })), 
            meta: { totalItems: perms.length } });
}); 

module.exports = router;