import bcryptjs from "bcryptjs";
import { eq } from "drizzle-orm";
import { Router, type Request, type Response } from "express";
import { db } from "../db";
import { users, type NewUser } from "../db/schema";

const authRouter = Router();

interface LoginBody {
  email: string;
  password: string;
}

interface SignUpBody {
  name: string;
  email: string;
  password: string;
}

authRouter.post(
  "/signup",
  async (req: Request<{}, {}, SignUpBody>, res: Response) => {
    try {
      // Get req body
      const { name, email, password } = req.body;
      // Check if the user already exists
      const existingUser = await db
        .select()
        .from(users)
        .where(eq(users.email, email));

      if (existingUser.length) {
        res.status(400).json({ msg: "User with same email already exists!" });
        return;
      }

      // Hashed Password
      const hashedPassword = await bcryptjs.hash(password, 8);

      // Create a new user and store in db
      const newUser: NewUser = {
        name,
        email,
        password: hashedPassword,
      };

      const [user] = await db.insert(users).values(newUser).returning();
      res.status(201).json(user);
    } catch (e) {
      res.status(500).json({ error: e });
    }
  },
);

authRouter.post(
  "/login",
  async (req: Request<{}, {}, LoginBody>, res: Response) => {
    try {
      // Get req body
      const { email, password } = req.body;
      // Check if the user doesn't exist
      const [existingUser] = await db
        .select()
        .from(users)
        .where(eq(users.email, email));

      if (!existingUser) {
        res.status(400).json({ msg: "User with this email doesn't exist!" });
        return;
      }

      // Hashed Password
      const isMatch = await bcryptjs.compare(password, existingUser.password);
      if (!isMatch) {
        res.status(400).json({ msg: "Incorrect Password!" });
        return;
      }

      res.status(200).json(existingUser);
    } catch (e) {
      res.status(500).json({ error: e });
    }
  },
);

authRouter.get("/", (req, res) => {
  res.send("Faaaaaaaaaaaaaaaaa!!");
});

export default authRouter;
