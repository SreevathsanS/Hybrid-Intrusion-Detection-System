import { render, screen, fireEvent, act } from "@testing-library/react";
import App from "./App";
import { sample } from "./feed";

jest.mock("recharts", () => ({
  ...jest.requireActual("recharts"),
  ResponsiveContainer: () => null,
}));
let socket;
beforeEach(() => {
  window.history.replaceState(null, "", "/");
  window.WebSocket = jest.fn(() => {
    socket = { close: jest.fn() };
    return socket;
  });
});

test("offline state is distinct from demo and filtering works", () => {
  render(<App />);
  fireEvent.click(screen.getByText("Explore demo"));
  expect(socket.close).toHaveBeenCalled();
  expect(screen.getByText(/Simulated events/)).toBeInTheDocument();
  fireEvent.click(screen.getByText("View all"));
  fireEvent.change(screen.getByRole("textbox"), {
    target: { value: "192.0.2.25" },
  });
  expect(screen.getAllByRole("row")).toHaveLength(2);
});

test("live snapshot updates the UI and clears on disconnect", () => {
  render(<App />);
  act(() => socket.onmessage({ data: JSON.stringify(sample) }));
  expect(screen.getByText("Sensor online")).toBeInTheDocument();
  act(() => socket.onclose());
  expect(screen.getByText("Sensor unavailable")).toBeInTheDocument();
  expect(screen.queryByText("192.0.2.25")).toBeNull();
});
