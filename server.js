// import swagger ui package to render docs page
const swaggerUi = require("swagger-ui-express");

// import yaml loader to read swagger.yaml file
const YAML = require("yamljs");

// load swagger yaml from docs folder
const swaggerDocument = YAML.load("./docs/swagger.yaml");

// load env variables from .env
require("dotenv").config();

// import express to build api routes
const express = require("express");

// import db helper to run postgres queries
const db = require("./db");

// import bcrypt for password hash compare
const bcrypt = require("bcrypt");

// import session middleware for login sessions
const session = require("express-session");

// import passport auth core
const passport = require("passport");

// import local strategy (email + password)
const LocalStrategy = require("passport-local").Strategy;

// create express app
const app = express();

// choose app port
const PORT = process.env.PORT || 3000;

// expose docs at /api-docs
app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(swaggerDocument));

// read json bodies
app.use(express.json());

// create session so passport can keep user logged in
app.use(
  session({
    secret: process.env.SESSION_SECRET || "dev_secret_change_me",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: false,
      maxAge: 1000 * 60 * 60 * 24,
    },
  })
);

// start passport middlewares
app.use(passport.initialize());
app.use(passport.session());

// tell passport how to verify login credentials
passport.use(
  new LocalStrategy(
    {
      usernameField: "email",
      passwordField: "password",
    },
    async (email, password, done) => {
      try {
        // normalize email before searching
        const cleanEmail = email.trim().toLowerCase();

        // load user with password hash for comparison
        const result = await db.query(
          `SELECT id, first_name, last_name, email, role, password_hash
           FROM users
           WHERE email = $1`,
          [cleanEmail]
        );

        // if user not found, fail login
        if (result.rowCount === 0) {
          return done(null, false, { message: "Invalid email or password" });
        }

        const dbUser = result.rows[0];

        // compare plain password with hashed password
        const isMatch = await bcrypt.compare(password, dbUser.password_hash);

        // fail login if password does not match
        if (!isMatch) {
          return done(null, false, { message: "Invalid email or password" });
        }

        // build safe user object without password hash
        const safeUser = {
          id: dbUser.id,
          first_name: dbUser.first_name,
          last_name: dbUser.last_name,
          email: dbUser.email,
          role: dbUser.role,
        };

        // success login
        return done(null, safeUser);
      } catch (error) {
        return done(error);
      }
    }
  )
);

// store only user id in the session cookie
passport.serializeUser((user, done) => {
  done(null, user.id);
});

// on next requests, load full user from stored id
passport.deserializeUser(async (id, done) => {
  try {
    const result = await db.query(
      `SELECT id, first_name, last_name, email, role
       FROM users
       WHERE id = $1`,
      [id]
    );

    if (result.rowCount === 0) {
      return done(null, false);
    }

    return done(null, result.rows[0]);
  } catch (error) {
    return done(error);
  }
});

// simple health route
app.get("/", (req, res) => {
  res.send("E-commerce API is running");
});

// db connection test route
app.get("/db-test", async (req, res) => {
  try {
    const result = await db.query("SELECT NOW() AS server_time");

    return res.status(200).json({
      ok: true,
      time: result.rows[0].server_time,
    });
  } catch (error) {
    return res.status(500).json({
      ok: false,
      message: "Database connection failed",
      error: error.message,
    });
  }
});

// register new user
app.post("/register", async (req, res) => {
  try {
    // read fields from body
    const { firstName, lastName, email, password } = req.body;

    // check required fields
    if (!firstName || !lastName || !email || !password) {
      return res.status(400).json({
        message: "firstName, lastName, email, and password are required",
      });
    }

    // basic password rule
    if (password.length < 6) {
      return res.status(400).json({
        message: "Password must be at least 6 characters",
      });
    }

    // normalize email
    const cleanEmail = email.trim().toLowerCase();

    // check duplicate user
    const existingUser = await db.query("SELECT id FROM users WHERE email = $1", [
      cleanEmail,
    ]);

    if (existingUser.rowCount > 0) {
      return res.status(409).json({
        message: "User already exists",
      });
    }

    // hash password before insert
    const passwordHash = await bcrypt.hash(password, 10);

    // save user
    const result = await db.query(
      `INSERT INTO users (first_name, last_name, email, password_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, first_name, last_name, email, role, created_at`,
      [firstName.trim(), lastName.trim(), cleanEmail, passwordHash]
    );

    return res.status(201).json({
      message: "User registered successfully",
      user: result.rows[0],
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        message: "User already exists",
      });
    }

    return res.status(500).json({
      message: "Registration failed",
      error: error.message,
    });
  }
});

// login route with passport local strategy
app.post("/login", (req, res, next) => {
  passport.authenticate("local", (error, user, info) => {
    if (error) {
      return res.status(500).json({
        message: "Login failed",
        error: error.message,
      });
    }

    if (!user) {
      return res.status(401).json({
        message: info?.message || "Invalid email or password",
      });
    }

    // this creates the logged-in session after auth success
    req.logIn(user, (loginError) => {
      if (loginError) {
        return res.status(500).json({
          message: "Login failed",
          error: loginError.message,
        });
      }

      return res.status(200).json({
        message: "Login successful",
        user,
      });
    });
  })(req, res, next);
});

// this middleware checks both login and admin role for product write routes
function requireProductAdmin(req, res, next) {
  // user must be logged in first
  if (!req.isAuthenticated()) {
    return res.status(401).json({ message: "Not logged in" });
  }

  // only admin can create/update/delete products
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Forbidden: admin only" });
  }

  // everything ok, continue to route
  return next();
}

// route to check current logged-in user
app.get("/me", (req, res) => {
  if (!req.isAuthenticated()) {
    return res.status(401).json({
      message: "Not logged in",
    });
  }

  return res.status(200).json({
    user: req.user,
  });
});

// logout route to clear login session
app.post("/logout", (req, res, next) => {
  req.logout((error) => {
    if (error) {
      return next(error);
    }

    req.session.destroy(() => {
      res.clearCookie("connect.sid");
      return res.status(200).json({
        message: "Logged out",
      });
    });
  });
});

// small helper to validate ids from params/query
const toPositiveInt = (value) => {
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
};

// get all products (optional filter by category id)
// example: GET /products?category=1
app.get("/products", async (req, res) => {
  try {
    const rawCategory = req.query.category;
    const categoryId = rawCategory ? toPositiveInt(rawCategory) : null;

    // reject invalid category query value
    if (rawCategory && !categoryId) {
      return res.status(400).json({ message: "Invalid category id" });
    }

    const values = [];
    let whereSql = "";

    // apply category filter only when provided
    if (categoryId) {
      values.push(categoryId);
      whereSql = "WHERE category_id = $1";
    }

    const result = await db.query(
      `SELECT id, name, description, price, stock_qty, image_url, is_active, category_id, created_at, updated_at
       FROM products
       ${whereSql}
       ORDER BY id ASC`,
      values
    );

    return res.status(200).json({ products: result.rows });
  } catch (error) {
    return res.status(500).json({ message: "Failed to fetch products", error: error.message });
  }
});

// get one product by id
app.get("/products/:productId", async (req, res) => {
  try {
    const productId = toPositiveInt(req.params.productId);

    // reject invalid product id
    if (!productId) {
      return res.status(400).json({ message: "Invalid product id" });
    }

    const result = await db.query(
      `SELECT id, name, description, price, stock_qty, image_url, is_active, category_id, created_at, updated_at
       FROM products
       WHERE id = $1`,
      [productId]
    );

    // return 404 when product does not exist
    if (result.rowCount === 0) {
      return res.status(404).json({ message: "Product not found" });
    }

    return res.status(200).json({ product: result.rows[0] });
  } catch (error) {
    return res.status(500).json({ message: "Failed to fetch product", error: error.message });
  }
});

// create a product
app.post("/products", requireProductAdmin, async (req, res) => {

  try {
    const { name, description, price, stockQty, imageUrl, isActive, categoryId } = req.body;

    // validate required fields
    if (!name || price === undefined) {
      return res.status(400).json({ message: "name and price are required" });
    }

    const cleanName = String(name).trim();
    const cleanPrice = Number(price);
    const cleanStockQty = stockQty === undefined ? 0 : Number(stockQty);

    // validate numeric fields
    if (!cleanName) return res.status(400).json({ message: "name is required" });
    if (!Number.isFinite(cleanPrice) || cleanPrice < 0) {
      return res.status(400).json({ message: "price must be a non-negative number" });
    }
    if (!Number.isInteger(cleanStockQty) || cleanStockQty < 0) {
      return res.status(400).json({ message: "stockQty must be a non-negative integer" });
    }

    // validate category id if sent
    let cleanCategoryId = null;
    if (categoryId !== undefined && categoryId !== null) {
      cleanCategoryId = toPositiveInt(categoryId);
      if (!cleanCategoryId) {
        return res.status(400).json({ message: "Invalid categoryId" });
      }
    }

    const result = await db.query(
      `INSERT INTO products (name, description, price, stock_qty, image_url, is_active, category_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING id, name, description, price, stock_qty, image_url, is_active, category_id, created_at, updated_at`,
      [
        cleanName,
        description ?? null,
        cleanPrice,
        cleanStockQty,
        imageUrl ?? null,
        isActive === undefined ? true : Boolean(isActive),
        cleanCategoryId,
      ]
    );

    return res.status(201).json({ message: "Product created", product: result.rows[0] });
  } catch (error) {
    return res.status(500).json({ message: "Failed to create product", error: error.message });
  }
});

// update a product (partial update allowed)
app.put("/products/:productId", requireProductAdmin, async (req, res) => {

  try {
    const productId = toPositiveInt(req.params.productId);

    // reject invalid product id
    if (!productId) {
      return res.status(400).json({ message: "Invalid product id" });
    }

    const { name, description, price, stockQty, imageUrl, isActive, categoryId } = req.body;

    // build dynamic update fields only for values that were sent
    const updates = [];
    const values = [];
    let i = 1;

    if (name !== undefined) {
      const cleanName = String(name).trim();
      if (!cleanName) return res.status(400).json({ message: "name cannot be empty" });
      updates.push(`name = $${i++}`);
      values.push(cleanName);
    }

    if (description !== undefined) {
      updates.push(`description = $${i++}`);
      values.push(description);
    }

    if (price !== undefined) {
      const cleanPrice = Number(price);
      if (!Number.isFinite(cleanPrice) || cleanPrice < 0) {
        return res.status(400).json({ message: "price must be a non-negative number" });
      }
      updates.push(`price = $${i++}`);
      values.push(cleanPrice);
    }

    if (stockQty !== undefined) {
      const cleanStockQty = Number(stockQty);
      if (!Number.isInteger(cleanStockQty) || cleanStockQty < 0) {
        return res.status(400).json({ message: "stockQty must be a non-negative integer" });
      }
      updates.push(`stock_qty = $${i++}`);
      values.push(cleanStockQty);
    }

    if (imageUrl !== undefined) {
      updates.push(`image_url = $${i++}`);
      values.push(imageUrl);
    }

    if (isActive !== undefined) {
      updates.push(`is_active = $${i++}`);
      values.push(Boolean(isActive));
    }

    if (categoryId !== undefined) {
      if (categoryId === null) {
        updates.push(`category_id = $${i++}`);
        values.push(null);
      } else {
        const cleanCategoryId = toPositiveInt(categoryId);
        if (!cleanCategoryId) return res.status(400).json({ message: "Invalid categoryId" });
        updates.push(`category_id = $${i++}`);
        values.push(cleanCategoryId);
      }
    }

    // require at least one field to update
    if (updates.length === 0) {
      return res.status(400).json({ message: "No fields provided to update" });
    }

    updates.push(`updated_at = NOW()`);
    values.push(productId);

    const result = await db.query(
      `UPDATE products
       SET ${updates.join(", ")}
       WHERE id = $${i}
       RETURNING id, name, description, price, stock_qty, image_url, is_active, category_id, created_at, updated_at`,
      values
    );

    // return 404 when product does not exist
    if (result.rowCount === 0) {
      return res.status(404).json({ message: "Product not found" });
    }

    return res.status(200).json({ message: "Product updated", product: result.rows[0] });
  } catch (error) {
    return res.status(500).json({ message: "Failed to update product", error: error.message });
  }
});

// delete a product
app.delete("/products/:productId", requireProductAdmin, async (req, res) => {

  try {
    const productId = toPositiveInt(req.params.productId);

    // reject invalid product id
    if (!productId) {
      return res.status(400).json({ message: "Invalid product id" });
    }

    const result = await db.query("DELETE FROM products WHERE id = $1 RETURNING id", [productId]);

    // return 404 when product does not exist
    if (result.rowCount === 0) {
      return res.status(404).json({ message: "Product not found" });
    }

    return res.status(204).send();
  } catch (error) {
    return res.status(500).json({ message: "Failed to delete product", error: error.message });
  }
});

// helper middleware to require logged-in user
const requireAuth = (req, res, next) => {
  // block request if no active login session
  if (!req.isAuthenticated()) {
    return res.status(401).json({ message: "Not logged in" });
  }

  // continue when user is authenticated
  return next();
};

// helper middleware to allow only admin users
const requireAdmin = (req, res, next) => {
  // block request if user role is not admin
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Forbidden: admin only" });
  }

  // continue for admins
  return next();
};

// helper to validate numeric ids in params
const parseId = (value) => {
  const id = Number(value);
  return Number.isInteger(id) && id > 0 ? id : null;
};

// GET /users -> list all users (admin only)
app.get("/users", requireAuth, requireAdmin, async (req, res) => {
  try {
    // select users without password hash
    const result = await db.query(
      `SELECT id, first_name, last_name, email, role, created_at, updated_at
       FROM users
       ORDER BY id ASC`
    );

    // return all users
    return res.status(200).json({ users: result.rows });
  } catch (error) {
    // fallback server error
    return res.status(500).json({
      message: "Failed to fetch users",
      error: error.message,
    });
  }
});

// GET /users/:userId -> get one user (self or admin)
app.get("/users/:userId", requireAuth, async (req, res) => {
  try {
    // validate user id param
    const userId = parseId(req.params.userId);

    if (!userId) {
      return res.status(400).json({ message: "Invalid user id" });
    }

    // allow access only to own profile or admin
    const isOwner = req.user.id === userId;
    const isAdmin = req.user.role === "admin";

    if (!isOwner && !isAdmin) {
      return res.status(403).json({ message: "Forbidden" });
    }

    // fetch user by id
    const result = await db.query(
      `SELECT id, first_name, last_name, email, role, created_at, updated_at
       FROM users
       WHERE id = $1`,
      [userId]
    );

    // return 404 if user not found
    if (result.rowCount === 0) {
      return res.status(404).json({ message: "User not found" });
    }

    // return user info
    return res.status(200).json({ user: result.rows[0] });
  } catch (error) {
    // fallback server error
    return res.status(500).json({
      message: "Failed to fetch user",
      error: error.message,
    });
  }
});

// PUT /users/:userId -> update user (self or admin)
app.put("/users/:userId", requireAuth, async (req, res) => {
  try {
    // validate user id param
    const userId = parseId(req.params.userId);

    if (!userId) {
      return res.status(400).json({ message: "Invalid user id" });
    }

    // allow update only for own profile or admin
    const isOwner = req.user.id === userId;
    const isAdmin = req.user.role === "admin";

    if (!isOwner && !isAdmin) {
      return res.status(403).json({ message: "Forbidden" });
    }

    // read optional fields for update
    const { firstName, lastName, email, password, role } = req.body;

    // build dynamic update query
    const updates = [];
    const values = [];
    let i = 1;

    // update first name if provided
    if (firstName !== undefined) {
      const cleanFirstName = String(firstName).trim();
      if (!cleanFirstName) {
        return res.status(400).json({ message: "firstName cannot be empty" });
      }
      updates.push(`first_name = $${i++}`);
      values.push(cleanFirstName);
    }

    // update last name if provided
    if (lastName !== undefined) {
      const cleanLastName = String(lastName).trim();
      if (!cleanLastName) {
        return res.status(400).json({ message: "lastName cannot be empty" });
      }
      updates.push(`last_name = $${i++}`);
      values.push(cleanLastName);
    }

    // update email if provided
    if (email !== undefined) {
      const cleanEmail = String(email).trim().toLowerCase();
      if (!cleanEmail) {
        return res.status(400).json({ message: "email cannot be empty" });
      }
      updates.push(`email = $${i++}`);
      values.push(cleanEmail);
    }

    // update password if provided (hash before save)
    if (password !== undefined) {
      if (String(password).length < 6) {
        return res.status(400).json({ message: "Password must be at least 6 characters" });
      }
      const passwordHash = await bcrypt.hash(String(password), 10);
      updates.push(`password_hash = $${i++}`);
      values.push(passwordHash);
    }

    // allow role update only for admins
    if (role !== undefined) {
      if (!isAdmin) {
        return res.status(403).json({ message: "Only admin can update role" });
      }

      if (role !== "customer" && role !== "admin") {
        return res.status(400).json({ message: "role must be customer or admin" });
      }

      updates.push(`role = $${i++}`);
      values.push(role);
    }

    // block empty update requests
    if (updates.length === 0) {
      return res.status(400).json({ message: "No fields provided to update" });
    }

    // always update timestamp
    updates.push(`updated_at = NOW()`);

    // user id for where clause
    values.push(userId);

    // execute update and return safe user fields
    const result = await db.query(
      `UPDATE users
       SET ${updates.join(", ")}
       WHERE id = $${i}
       RETURNING id, first_name, last_name, email, role, created_at, updated_at`,
      values
    );

    // return 404 if user does not exist
    if (result.rowCount === 0) {
      return res.status(404).json({ message: "User not found" });
    }

    // success response
    return res.status(200).json({
      message: "User updated successfully",
      user: result.rows[0],
    });
  } catch (error) {
    // handle duplicate email conflict
    if (error.code === "23505") {
      return res.status(409).json({ message: "Email already in use" });
    }

    // fallback server error
    return res.status(500).json({
      message: "Failed to update user",
      error: error.message,
    });
  }
});

// create a new active cart for logged-in user
app.post("/cart", requireAuth, async (req, res) => {
  try {
    // insert new cart linked to current user
    const result = await db.query(
      `INSERT INTO carts (user_id, status)
       VALUES ($1, 'active')
       RETURNING id, user_id, status, created_at, updated_at`,
      [req.user.id]
    );

    // return created cart
    return res.status(201).json({
      message: "Cart created",
      cart: result.rows[0],
    });
  } catch (error) {
    // fallback server error
    return res.status(500).json({
      message: "Failed to create cart",
      error: error.message,
    });
  }
});

// add/update product in cart
// body: { "productId": 1, "quantity": 2 }
app.post("/cart/:cartId", requireAuth, async (req, res) => {
  try {
    // validate cart id
    const cartId = parseId(req.params.cartId);
    if (!cartId) {
      return res.status(400).json({ message: "Invalid cart id" });
    }

    // validate body values
    const { productId, quantity } = req.body;
    const cleanProductId = parseId(productId);
    const cleanQty = Number(quantity);

    if (!cleanProductId) {
      return res.status(400).json({ message: "Invalid productId" });
    }

    if (!Number.isInteger(cleanQty) || cleanQty <= 0) {
      return res.status(400).json({ message: "quantity must be a positive integer" });
    }

    // load cart and make sure current user owns it
    const cartResult = await db.query(
      `SELECT id, user_id, status
       FROM carts
       WHERE id = $1`,
      [cartId]
    );

    if (cartResult.rowCount === 0) {
      return res.status(404).json({ message: "Cart not found" });
    }

    const cart = cartResult.rows[0];

    if (cart.user_id !== req.user.id && req.user.role !== "admin") {
      return res.status(403).json({ message: "Forbidden" });
    }

    if (cart.status !== "active") {
      return res.status(400).json({ message: "Cannot modify a non-active cart" });
    }

    // load product and unit price
    const productResult = await db.query(
      `SELECT id, price, is_active
       FROM products
       WHERE id = $1`,
      [cleanProductId]
    );

    if (productResult.rowCount === 0) {
      return res.status(404).json({ message: "Product not found" });
    }

    const product = productResult.rows[0];

    if (!product.is_active) {
      return res.status(400).json({ message: "Product is not active" });
    }

    // insert item, or if same product exists in cart, increase quantity
    const itemResult = await db.query(
      `INSERT INTO cart_items (cart_id, product_id, quantity, unit_price)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (cart_id, product_id)
       DO UPDATE SET
         quantity = cart_items.quantity + EXCLUDED.quantity,
         unit_price = EXCLUDED.unit_price,
         updated_at = NOW()
       RETURNING id, cart_id, product_id, quantity, unit_price, created_at, updated_at`,
      [cartId, cleanProductId, cleanQty, product.price]
    );

    // bump cart updated time
    await db.query(`UPDATE carts SET updated_at = NOW() WHERE id = $1`, [cartId]);

    // return the cart item
    return res.status(200).json({
      message: "Cart updated",
      item: itemResult.rows[0],
    });
  } catch (error) {
    // fallback server error
    return res.status(500).json({
      message: "Failed to update cart",
      error: error.message,
    });
  }
});

// get full cart with items
app.get("/cart/:cartId", requireAuth, async (req, res) => {
  try {
    // validate cart id
    const cartId = parseId(req.params.cartId);
    if (!cartId) {
      return res.status(400).json({ message: "Invalid cart id" });
    }

    // fetch cart
    const cartResult = await db.query(
      `SELECT id, user_id, status, created_at, updated_at
       FROM carts
       WHERE id = $1`,
      [cartId]
    );

    if (cartResult.rowCount === 0) {
      return res.status(404).json({ message: "Cart not found" });
    }

    const cart = cartResult.rows[0];

    // allow only cart owner or admin
    if (cart.user_id !== req.user.id && req.user.role !== "admin") {
      return res.status(403).json({ message: "Forbidden" });
    }

    // fetch items with product details
    const itemsResult = await db.query(
      `SELECT
         ci.id,
         ci.product_id,
         p.name AS product_name,
         ci.quantity,
         ci.unit_price,
         (ci.quantity * ci.unit_price) AS line_total
       FROM cart_items ci
       JOIN products p ON p.id = ci.product_id
       WHERE ci.cart_id = $1
       ORDER BY ci.id ASC`,
      [cartId]
    );

    // calculate total amount
    const total = itemsResult.rows.reduce((sum, item) => {
      return sum + Number(item.line_total);
    }, 0);

    // return cart with items and total
    return res.status(200).json({
      cart,
      items: itemsResult.rows,
      totalAmount: total,
    });
  } catch (error) {
    // fallback server error
    return res.status(500).json({
      message: "Failed to fetch cart",
      error: error.message,
    });
  }
});

// fake payment validator (for now we do not charge real money)
const processPaymentMock = async (paymentDetails, totalAmount) => {
  // make sure payment object exists
  if (!paymentDetails) {
    return { ok: false, message: "paymentDetails are required" };
  }

  // read payment fields
  const { cardNumber, cardName, expMonth, expYear, cvc, forceFail } = paymentDetails;

  // allow manual fail testing
  if (forceFail === true) {
    return { ok: false, message: "Payment declined (forced for testing)" };
  }

  // very basic input checks for mock payment
  const cleanCard = String(cardNumber || "").replace(/\s/g, "");
  const cleanName = String(cardName || "").trim();
  const cleanCvc = String(cvc || "").trim();
  const month = Number(expMonth);
  const year = Number(expYear);

  if (cleanCard.length < 12 || cleanCard.length > 19) {
    return { ok: false, message: "Invalid card number" };
  }

  if (!cleanName) {
    return { ok: false, message: "cardName is required" };
  }

  if (!Number.isInteger(month) || month < 1 || month > 12) {
    return { ok: false, message: "Invalid expMonth" };
  }

  if (!Number.isInteger(year) || year < new Date().getFullYear()) {
    return { ok: false, message: "Invalid expYear" };
  }

  if (cleanCvc.length < 3 || cleanCvc.length > 4) {
    return { ok: false, message: "Invalid cvc" };
  }

  // mock success response
  return {
    ok: true,
    transactionId: `mock_txn_${Date.now()}`,
    amountCharged: totalAmount,
  };
};

// checkout endpoint: create order from cart
app.post("/cart/:cartId/checkout", requireAuth, async (req, res) => {
  const client = await db.pool.connect();

  try {
    // validate cart id
    const cartId = parseId(req.params.cartId);
    if (!cartId) {
      return res.status(400).json({ message: "Invalid cart id" });
    }

    // shipping address is required by orders table
    const shippingAddress = String(req.body.shippingAddress || "").trim();
    if (!shippingAddress) {
      return res.status(400).json({ message: "shippingAddress is required" });
    }

    await client.query("BEGIN");

    // lock cart row so two checkouts cannot run at the same time
    const cartResult = await client.query(
      `SELECT id, user_id, status
       FROM carts
       WHERE id = $1
       FOR UPDATE`,
      [cartId]
    );

    if (cartResult.rowCount === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Cart not found" });
    }

    const cart = cartResult.rows[0];

    // only owner or admin can checkout this cart
    if (cart.user_id !== req.user.id && req.user.role !== "admin") {
      await client.query("ROLLBACK");
      return res.status(403).json({ message: "Forbidden" });
    }

    // only active carts can be checked out
    if (cart.status !== "active") {
      await client.query("ROLLBACK");
      return res.status(400).json({ message: "Cart is not active" });
    }

    // load cart items and lock product rows for stock updates
    const itemsResult = await client.query(
      `SELECT
         ci.product_id,
         ci.quantity,
         ci.unit_price,
         p.name,
         p.stock_qty,
         p.is_active
       FROM cart_items ci
       JOIN products p ON p.id = ci.product_id
       WHERE ci.cart_id = $1
       FOR UPDATE OF p`,
      [cartId]
    );

    if (itemsResult.rowCount === 0) {
      await client.query("ROLLBACK");
      return res.status(400).json({ message: "Cart is empty" });
    }

    // validate product status and stock
    for (const item of itemsResult.rows) {
      if (!item.is_active) {
        await client.query("ROLLBACK");
        return res.status(400).json({
          message: `Product "${item.name}" is not active`,
        });
      }

      if (Number(item.stock_qty) < Number(item.quantity)) {
        await client.query("ROLLBACK");
        return res.status(409).json({
          message: `Insufficient stock for "${item.name}"`,
        });
      }
    }

    // compute order total from cart items
    const totalAmount = itemsResult.rows.reduce((sum, item) => {
      return sum + Number(item.quantity) * Number(item.unit_price);
    }, 0);

    // mock payment processing
    const payment = await processPaymentMock(req.body.paymentDetails, totalAmount);
    if (!payment.ok) {
      await client.query("ROLLBACK");
      return res.status(402).json({
        message: "Payment failed",
        error: payment.message,
      });
    }

    // create order after payment success
    const orderResult = await client.query(
      `INSERT INTO orders (user_id, cart_id, status, total_amount, shipping_address, placed_at)
       VALUES ($1, $2, 'paid', $3, $4, NOW())
       RETURNING id, user_id, cart_id, status, total_amount, shipping_address, placed_at, created_at, updated_at`,
      [cart.user_id, cartId, totalAmount, shippingAddress]
    );

    const order = orderResult.rows[0];

    // copy cart items into order_items snapshot
    for (const item of itemsResult.rows) {
      const qty = Number(item.quantity);
      const unitPrice = Number(item.unit_price);
      const lineTotal = qty * unitPrice;

      await client.query(
        `INSERT INTO order_items (order_id, product_id, quantity, unit_price, line_total)
         VALUES ($1, $2, $3, $4, $5)`,
        [order.id, item.product_id, qty, unitPrice, lineTotal]
      );

      // reduce stock after successful payment
      await client.query(
        `UPDATE products
         SET stock_qty = stock_qty - $1, updated_at = NOW()
         WHERE id = $2`,
        [qty, item.product_id]
      );
    }

    // mark cart as converted so it cannot be reused
    await client.query(
      `UPDATE carts
       SET status = 'converted', updated_at = NOW()
       WHERE id = $1`,
      [cartId]
    );

    await client.query("COMMIT");

    // return checkout result
    return res.status(201).json({
      message: "Checkout successful",
      order,
      payment: {
        transactionId: payment.transactionId,
        amountCharged: payment.amountCharged,
      },
    });
  } catch (error) {
    await client.query("ROLLBACK");
    return res.status(500).json({
      message: "Checkout failed",
      error: error.message,
    });
  } finally {
    client.release();
  }
});

// get orders list
// normal user sees only their orders
// admin sees all orders
app.get("/orders", requireAuth, async (req, res) => {
  try {
    let result;

    // admin gets everything
    if (req.user.role === "admin") {
      result = await db.query(
        `SELECT id, user_id, cart_id, status, total_amount, shipping_address, placed_at, created_at, updated_at
         FROM orders
         ORDER BY placed_at DESC`
      );
    } else {
      // normal user gets only own orders
      result = await db.query(
        `SELECT id, user_id, cart_id, status, total_amount, shipping_address, placed_at, created_at, updated_at
         FROM orders
         WHERE user_id = $1
         ORDER BY placed_at DESC`,
        [req.user.id]
      );
    }

    // return orders array
    return res.status(200).json({ orders: result.rows });
  } catch (error) {
    // fallback error
    return res.status(500).json({
      message: "Failed to fetch orders",
      error: error.message,
    });
  }
});

// get single order by id
// user can open own order, admin can open any
app.get("/orders/:orderId", requireAuth, async (req, res) => {
  try {
    // validate order id
    const orderId = parseId(req.params.orderId);
    if (!orderId) {
      return res.status(400).json({ message: "Invalid order id" });
    }

    // fetch order header
    const orderResult = await db.query(
      `SELECT id, user_id, cart_id, status, total_amount, shipping_address, placed_at, created_at, updated_at
       FROM orders
       WHERE id = $1`,
      [orderId]
    );

    if (orderResult.rowCount === 0) {
      return res.status(404).json({ message: "Order not found" });
    }

    const order = orderResult.rows[0];

    // check access
    const isOwner = order.user_id === req.user.id;
    const isAdmin = req.user.role === "admin";

    if (!isOwner && !isAdmin) {
      return res.status(403).json({ message: "Forbidden" });
    }

    // fetch order items
    const itemsResult = await db.query(
      `SELECT
         oi.id,
         oi.product_id,
         p.name AS product_name,
         oi.quantity,
         oi.unit_price,
         oi.line_total
       FROM order_items oi
       JOIN products p ON p.id = oi.product_id
       WHERE oi.order_id = $1
       ORDER BY oi.id ASC`,
      [orderId]
    );

    // return order + its items
    return res.status(200).json({
      order,
      items: itemsResult.rows,
    });
  } catch (error) {
    // fallback error
    return res.status(500).json({
      message: "Failed to fetch order",
      error: error.message,
    });
  }
});

// start server
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
