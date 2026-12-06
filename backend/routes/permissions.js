const express = require("express");
const { authenticate } = require("../middleware/auth");

const router = express.Router();
router.use(authenticate);

// (route sẽ viết sau)

module.exports = router;