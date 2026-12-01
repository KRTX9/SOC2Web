/**
 * Password rules shared by Register and ForgotPassword.
 * Kept out of the component file so React Fast Refresh works
 * (component modules should export only components).
 */
export const PASSWORD_RULES = {
  length: {
    test: (p) => p.length >= 8 && p.length <= 20,
    label: "8-20 Characters",
  },
  capital: {
    test: (p) => /[A-Z]/.test(p),
    label: "At least one capital letter",
  },
  number: { test: (p) => /[0-9]/.test(p), label: "At least one number" },
  noSpaces: { test: (p) => !/\s/.test(p), label: "No spaces" },
};

/** Validate a password and return { validation, strength } */
export function validatePassword(password) {
  const validation = {};
  for (const [key, rule] of Object.entries(PASSWORD_RULES)) {
    validation[key] = rule.test(password);
  }

  const validCount = Object.values(validation).filter(Boolean).length;
  let strength = "weak";
  if (validCount === 4) strength = "strong";
  else if (validCount >= 2) strength = "medium";

  return { validation, strength };
}
