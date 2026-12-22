import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "../i18n";
import "../style.css";
import { openMessage } from "./office";
import Pane from "./Pane";

const root = createRoot(document.getElementById("root")!);
openMessage().then((message) => root.render(<StrictMode><Pane message={message} /></StrictMode>));
