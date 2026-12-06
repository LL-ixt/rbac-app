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