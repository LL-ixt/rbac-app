const express = require("express");
const User = require("../models/User");
const Role = require("../models/Role");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { fail, detail, parsePaging, parseSort, escapeRegex, pageMeta, roleView } = require("../utils/http");

const router = express.Router();
router.use(authenticate);

// Số người dùng (chưa bị xóa) đang mang role 
const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: 
"deleted" } }); 
  
// Kiểm tra mảng mã quyền: đúng kiểu và tồn tại trong danh mục 
async function checkPermissionList(perms) { 
    if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string")) 
    return { status: 400, code: "VALIDATION_ERROR", details: 
    [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")] }; 
    const known = new Set((await Permission.find({ code: { $in: perms } })).map((p) => p.code)); 
    const unknown = perms.filter((p) => !known.has(p)); 
    if (unknown.length) 
    return { status: 400, code: "PERMISSION_NOT_FOUND", details: unknown.map((p) => detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)) }; 
    return null; 
}

router.get("/", requirePermission("roles:read"), async (req, res) => {
    const q = req.query;
    const details = [];
    const { page, limit } = parsePaging(q, details);
    const sort = parseSort(q.sort || "name", ["name", "code", "createdAt"], details);
    if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
    const filter = {};
    if (q.q) {
        const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i"};
        filter.$or = [{ name: re }, { code: re}];
    }

    const [roles, totalItems] = await Promise.all([
        Role.find(filter).sort({ ...sort, _id: 1}).skip((page - 1)*limit).limit(limit),
        Role.countDocuments(filter),
    ]);
    const counts = await Promise.all(roles.map((r) => countUsers(r._id)));
    res.json({ data: roles.map((r, i) => roleView(r, counts[i])), meta: pageMeta(page, limit, totalItems)});
    
});
module.exports = router;