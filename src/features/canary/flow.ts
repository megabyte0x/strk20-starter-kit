import type { AsyncStatus, FlowStep } from "./types";

export interface FlowTransition {
  step: FlowStep;
  status: AsyncStatus;
  message: string;
}

export function transition(
  current: FlowTransition,
  event:
    | { type: "start"; message: string }
    | { type: "succeed"; step?: FlowStep; message: string }
    | { type: "fail"; message: string }
    | { type: "navigate"; step: FlowStep },
): FlowTransition {
  switch (event.type) {
    case "start":
      return { ...current, status: "pending", message: event.message };
    case "succeed":
      return {
        step: event.step ?? current.step,
        status: "success",
        message: event.message,
      };
    case "fail":
      return { ...current, status: "error", message: event.message };
    case "navigate":
      return { step: event.step, status: "idle", message: "" };
  }
}

