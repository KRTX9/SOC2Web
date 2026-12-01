import { Check, X } from "lucide-react";
import { PASSWORD_RULES } from "../utils/passwordRules";

/**
 * Shared password strength / requirements UI for Register and ForgotPassword.
 * Rules and validation live in utils/passwordRules.js.
 */

/**
 * Password strength bar component
 */
export function PasswordStrengthBar({ strength }) {
  if (!strength) return null;

  const config = {
    strong: {
      width: "w-full",
      color: "bg-green-500",
      textColor: "text-green-500",
    },
    medium: {
      width: "w-2/3",
      color: "bg-yellow-500",
      textColor: "text-yellow-500",
    },
    weak: { width: "w-1/3", color: "bg-red-500", textColor: "text-red-500" },
  };

  const { width, color, textColor } = config[strength];

  return (
    <div className="mt-2">
      <div className="flex items-center gap-2 mb-2">
        <div className="flex-1 h-2 bg-dark-bg rounded-full overflow-hidden">
          <div
            className={`h-full transition-all duration-300 ${width} ${color}`}
          />
        </div>
        <span className={`text-xs font-medium ${textColor}`}>{strength}</span>
      </div>
    </div>
  );
}

/**
 * Password requirements tooltip component
 */
export function PasswordRequirements({ validation }) {
  if (!validation) return null;

  return (
    <div className="mt-2 p-3 bg-dark-surface border border-dark-border rounded-lg text-sm animate-slide-down">
      <p className="text-dark-text font-medium mb-2">Password must include:</p>
      <div className="space-y-1">
        {Object.entries(PASSWORD_RULES).map(([key, rule]) => {
          const passed = validation[key];
          return (
            <div key={key} className="flex items-center gap-2">
              {passed ? (
                <Check className="w-4 h-4 text-green-500" />
              ) : (
                <X className="w-4 h-4 text-red-500" />
              )}
              <span className={passed ? "text-green-500" : "text-red-500"}>
                {rule.label}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
