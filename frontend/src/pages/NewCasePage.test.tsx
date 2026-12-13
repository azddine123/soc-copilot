import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { renderAt } from "../test/render";
import { server } from "../test/server";
import { buildCaseForm } from "../lib/case-form";

const evtx = () => new File(["{}"], "dcsync.json", { type: "application/json" });

describe("nouvelle investigation", () => {
  it("test_submit_files_redirects_to_case", async () => {
    let received: FormData | null = null;
    server.use(
      http.post("/api/cases", async ({ request }) => {
        received = await request.formData();
        return HttpResponse.json({ id: "c42" }, { status: 201 });
      }),
      http.get("/api/cases/c42", () => HttpResponse.json({}, { status: 404 })),
    );
    const user = userEvent.setup();
    const { router } = renderAt("/nouveau");
    await user.upload(await screen.findByLabelText("Fichiers de journaux"), evtx());
    await user.type(screen.getByLabelText("Titre (facultatif)"), "DCSync");
    await user.click(screen.getByRole("button", { name: "Importer le cas" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/cas/c42"));
    // jsdom perd le nom du fichier en sérialisant le multipart : le nom est vérifié par
    // test_case_form_keeps_file_names, ici le contenu et le titre.
    const form = received as unknown as FormData;
    expect(await (form.getAll("files")[0] as Blob).text()).toBe("{}");
    expect(form.get("title")).toBe("DCSync");
  });

  it("test_paste_alert_only_is_accepted", async () => {
    let alertText: FormDataEntryValue | null = null;
    server.use(
      http.post("/api/cases", async ({ request }) => {
        alertText = (await request.formData()).get("alert_text");
        return HttpResponse.json({ id: "c7" }, { status: 201 });
      }),
      http.get("/api/cases/c7", () => HttpResponse.json({}, { status: 404 })),
    );
    const user = userEvent.setup();
    const { router } = renderAt("/nouveau");
    await user.type(await screen.findByLabelText("Alerte collée"), "EventID 4662");
    await user.click(screen.getByRole("button", { name: "Importer le cas" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/cas/c7"));
    expect(alertText).toBe("EventID 4662");
  });

  it("test_empty_form_cannot_submit", async () => {
    renderAt("/nouveau");
    expect(await screen.findByRole("button", { name: "Importer le cas" })).toBeDisabled();
  });

  it("test_413_shows_backend_message_and_keeps_files", async () => {
    server.use(
      http.post("/api/cases", () =>
        HttpResponse.json({ detail: "Fichier trop gros : 200 Mo au plus." }, { status: 413 }),
      ),
    );
    const user = userEvent.setup();
    renderAt("/nouveau");
    await user.upload(await screen.findByLabelText("Fichiers de journaux"), evtx());
    await user.click(screen.getByRole("button", { name: "Importer le cas" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Fichier trop gros : 200 Mo au plus.",
    );
    expect(screen.getByText("dcsync.json")).toBeInTheDocument();
  });

  it("test_a_selected_file_can_be_removed", async () => {
    const user = userEvent.setup();
    renderAt("/nouveau");
    await user.upload(await screen.findByLabelText("Fichiers de journaux"), evtx());
    await user.click(screen.getByRole("button", { name: "Retirer dcsync.json" }));
    expect(screen.queryByText("dcsync.json")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Importer le cas" })).toBeDisabled();
  });

  it("test_case_form_keeps_file_names", () => {
    const form = buildCaseForm([evtx()], "  ", " DCSync ");
    expect((form.get("files") as File).name).toBe("dcsync.json");
    expect(form.get("alert_text")).toBeNull();
    expect(form.get("title")).toBe("DCSync");
  });
});
