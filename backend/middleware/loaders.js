const Role = require("../models/Role");
const { fail, isObjectId } = require("../utils/http");

async function loadRole(req, res, next) { 
  const { roleId } = req.params; 
  const role = isObjectId(roleId) 
    ? await Role.findById(roleId) : null; 
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò."); 
  req.role = role; 
  next(); 
} 

module.exports = { loadRole };