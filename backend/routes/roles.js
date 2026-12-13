const express = require("express");
const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions } = require("../utils/rbac");
const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  roleView,
} = require("../utils/http");

const router = express.Router();
router.use(authenticate);

const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

async function checkPermissionList(perms) {
  if (!Array.isArray(perms) || !perms.every((permission) => typeof permission === "string"))
    return {
      status: 400,
      code: "VALIDATION_ERROR",
      details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")],
    };

  const uniquePermissions = [...new Set(perms)];
  const known = new Set((await Permission.find({ code: { $in: uniquePermissions } })).map((permission) => permission.code));
  const unknown = uniquePermissions.filter((permission) => !known.has(permission));
  if (unknown.length)
    return {
      status: 400,
      code: "PERMISSION_NOT_FOUND",
      details: unknown.map((permission) => detail("permissions", "NOT_FOUND", `Quyền '${permission}' không tồn tại.`)),
    };
  return null;
}

router.get("/", requirePermission("roles:read"), async (req, res) => {
  const query = req.query;
  const details = [];
  const { page, limit } = parsePaging(query, details);
  const sort = parseSort(query.sort || "name", ["name", "code", "createdAt"], details);
  if (query.q !== undefined && typeof query.q !== "string")
    details.push(detail("q", "INVALID_VALUE", "q phải là chuỗi."));
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  const filter = {};
  if (query.q) {
    const matcher = { $regex: escapeRegex(query.q.trim()), $options: "i" };
    filter.$or = [{ name: matcher }, { code: matcher }];
  }
  const [roles, totalItems] = await Promise.all([
    Role.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const userCounts = await Promise.all(roles.map((role) => countUsers(role._id)));
  res.json({
    data: roles.map((role, index) => roleView(role, userCounts[index])),
    meta: pageMeta(page, limit, totalItems),
  });
});

router.post("/", requirePermission("roles:create"), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["code", "name", "description", "permissions"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  const permissionError = await checkPermissionList(body.permissions);
  if (permissionError)
    return fail(res, permissionError.status, permissionError.code, "Danh sách quyền không hợp lệ.", permissionError.details);

  const missing = missingPermissions(body.permissions, req.permissions);
  if (missing.length)
    return fail(res, 403, "PRIVILEGE_ESCALATION", `Bạn không có quyền cấp: ${missing.join(", ")}.`);

  const role = await Role.create({
    code: body.code,
    name: body.name,
    description: body.description,
    permissions: [...new Set(body.permissions)],
  });
  res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
});

router.get("/:roleId", requirePermission("roles:read"), loadRole, async (req, res) => {
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

router.patch("/:roleId", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["name", "description"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  for (const key of ["name", "description"]) {
    if (key in body) req.role[key] = body[key];
  }
  await req.role.save();
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

router.delete("/:roleId", requirePermission("roles:delete"), loadRole, async (req, res) => {
  if (req.role.isSystem)
    return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");
  if ((await countUsers(req.role._id)) > 0)
    return fail(res, 409, "ROLE_IN_USE", "Không thể xóa vai trò đang được gán cho người dùng.");

  await Role.deleteOne({ _id: req.role._id });
  res.status(204).end();
});

router.get("/:roleId/permissions", requirePermission("roles:read"), loadRole, async (req, res) => {
  const permissions = await Permission.find({ code: { $in: req.role.permissions } }).sort({ resource: 1, code: 1 });
  res.json({
    data: permissions.map(({ code, resource, action, description }) => ({ code, resource, action, description })),
    meta: { totalItems: permissions.length },
  });
});

router.put("/:roleId/permissions", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["permissions"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  if (req.role.isSystem)
    return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể thay đổi quyền của vai trò hệ thống.");

  const permissionError = await checkPermissionList(body.permissions);
  if (permissionError)
    return fail(res, permissionError.status, permissionError.code, "Danh sách quyền không hợp lệ.", permissionError.details);

  const nextPermissions = [...new Set(body.permissions)];
  const oldSet = new Set(req.role.permissions);
  const nextSet = new Set(nextPermissions);
  const changed = [...new Set([...req.role.permissions, ...nextPermissions])].filter(
    (permission) => oldSet.has(permission) !== nextSet.has(permission)
  );
  const missing = missingPermissions(changed, req.permissions);
  if (missing.length)
    return fail(res, 403, "PRIVILEGE_ESCALATION", `Bạn không thể thay đổi quyền: ${missing.join(", ")}.`);

  req.role.permissions = nextPermissions;
  await req.role.save();
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

module.exports = router;
