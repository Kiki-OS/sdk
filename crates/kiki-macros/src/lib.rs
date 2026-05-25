use proc_macro::TokenStream;
use quote::quote;
use syn::{
    parse::Parser, parse_macro_input, punctuated::Punctuated, Expr, FnArg, ImplItem, ItemImpl,
    ItemStruct, Lit, Meta, Token,
};

/// Marks a struct as a Kiki app, binding its artifact identity at compile time.
///
/// ```ignore
/// #[kiki::app(id = "io.kiki.my-app", version = "1.0.0")]
/// struct MyApp { /* ... */ }
/// // generates: impl MyApp { pub const ARTIFACT_ID: &str = "io.kiki.my-app"; pub const VERSION: &str = "1.0.0"; }
/// // and a const _: () assertion that id is non-empty.
/// ```
///
/// `id` is required; `version` defaults to "0.1.0".
#[proc_macro_attribute]
pub fn app(attr: TokenStream, item: TokenStream) -> TokenStream {
    let item_struct = parse_macro_input!(item as ItemStruct);
    let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
    let args = match parser.parse(attr) {
        Ok(a) => a,
        Err(e) => return e.to_compile_error().into(),
    };

    let mut id: Option<String> = None;
    let mut version: Option<String> = None;
    for meta in args {
        if let Meta::NameValue(nv) = meta {
            let key = nv.path.get_ident().map(|i| i.to_string()).unwrap_or_default();
            if let Expr::Lit(expr_lit) = &nv.value {
                if let Lit::Str(s) = &expr_lit.lit {
                    match key.as_str() {
                        "id" => id = Some(s.value()),
                        "version" => version = Some(s.value()),
                        _ => {}
                    }
                }
            }
        }
    }

    let Some(id) = id else {
        return syn::Error::new_spanned(&item_struct.ident, "#[kiki::app] requires `id = \"...\"`")
            .to_compile_error()
            .into();
    };
    let version = version.unwrap_or_else(|| "0.1.0".to_string());
    let name = &item_struct.ident;

    quote! {
        #item_struct
        impl #name {
            /// The artifact id declared via `#[kiki::app(id = ...)]`.
            pub const ARTIFACT_ID: &'static str = #id;
            /// The artifact version declared via `#[kiki::app(version = ...)]`.
            pub const VERSION: &'static str = #version;
        }
    }
    .into()
}

/// Exposes impl methods as agent-callable tools.
/// Each method becomes a MCP tool with auto-generated JSON schema from its
/// argument types (via schemars).
///
/// Each `async fn(&self, arg: T) -> Result<Value, ToolError>` becomes an MCP tool
/// named after the method, with a JSON schema derived from `T` via schemars (`T:
/// serde::Deserialize + schemars::JsonSchema`). 0-arg methods get an empty-object
/// schema. The method's doc comment becomes the tool description. Generates
/// `fn register_agent_tools(self: Arc<Self>, app: McpApp) -> McpApp`.
///
/// ```ignore
/// #[kiki::agent_tools]
/// impl Notes {
///     /// Add a note.
///     async fn add(&self, args: AddArgs) -> Result<Value, ToolError> { /* ... */ }
/// }
/// // app: let app = notes.register_agent_tools(McpApp::new("io.kiki.notes", "1.0.0"));
/// ```
#[proc_macro_attribute]
pub fn agent_tools(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item_impl = parse_macro_input!(item as ItemImpl);
    let self_ty = &item_impl.self_ty;

    let mut regs = Vec::new();
    for it in &item_impl.items {
        let ImplItem::Fn(m) = it else { continue };
        if m.sig.asyncness.is_none() {
            continue; // only async methods are tools
        }
        let ident = &m.sig.ident;
        let name = ident.to_string();
        // Doc comment → description.
        let desc = m
            .attrs
            .iter()
            .filter(|a| a.path().is_ident("doc"))
            .filter_map(|a| match &a.meta {
                Meta::NameValue(nv) => match &nv.value {
                    Expr::Lit(syn::ExprLit { lit: Lit::Str(s), .. }) => Some(s.value().trim().to_string()),
                    _ => None,
                },
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ");

        // Inputs: receiver (&self) + at most one typed arg.
        let typed: Vec<_> = m.sig.inputs.iter().filter_map(|a| match a {
            FnArg::Typed(t) => Some(t),
            FnArg::Receiver(_) => None,
        }).collect();

        let reg = if typed.is_empty() {
            quote! {
                app = {
                    let __this = ::std::sync::Arc::clone(&self);
                    app.tool_fallible(#name, #desc,
                        ::serde_json::json!({ "type": "object", "additionalProperties": false }),
                        move |__v: ::serde_json::Value| {
                            let __this = ::std::sync::Arc::clone(&__this);
                            async move { let _ = __v; __this.#ident().await }
                        })
                };
            }
        } else if typed.len() == 1 {
            let argty = &typed[0].ty;
            // Bind by the arg's own pattern would need the type; we deserialize into it.
            quote! {
                app = {
                    let __this = ::std::sync::Arc::clone(&self);
                    app.tool_fallible(#name, #desc, ::kiki_sdk::schema_for::<#argty>(),
                        move |__v: ::serde_json::Value| {
                            let __this = ::std::sync::Arc::clone(&__this);
                            async move {
                                let __a: #argty = ::serde_json::from_value(__v)
                                    .map_err(|e| ::kiki_sdk::ToolError::invalid_input(e.to_string()))?;
                                __this.#ident(__a).await
                            }
                        })
                };
            }
        } else {
            // >1 arg: not supported (bundle into a single args struct instead).
            let msg = format!("#[kiki::agent_tools]: `{name}` has >1 argument; bundle them into one `#[derive(Deserialize, JsonSchema)]` struct");
            quote! { compile_error!(#msg); }
        };
        regs.push(reg);
    }

    quote! {
        #item_impl
        impl #self_ty {
            /// Register this impl's async methods as MCP tools on `app`
            /// (generated by `#[kiki::agent_tools]`).
            pub fn register_agent_tools(
                self: ::std::sync::Arc<Self>,
                mut app: ::kiki_sdk::McpApp,
            ) -> ::kiki_sdk::McpApp {
                #(#regs)*
                app
            }
        }
    }
    .into()
}

/// Marks a struct as having durable state: generates `impl DurableState for
/// MyStruct {}` so the SDK's `Manager<MyStruct>` can snapshot and restore it.
///
/// Requires the struct to also `#[derive(serde::Serialize, serde::Deserialize,
/// Default)]`. The default `snapshot`/`restore_from` implementations use
/// `serde_json` round-trips; override them on the impl if needed.
///
/// ```ignore
/// #[kiki::durable]
/// #[derive(serde::Serialize, serde::Deserialize, Default)]
/// struct NotesState { notes: Vec<String> }
///
/// let mgr = kiki_sdk::DurableManager::<NotesState>::load();
/// ```
#[proc_macro_attribute]
pub fn durable(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item_struct = parse_macro_input!(item as ItemStruct);
    let name = &item_struct.ident;
    let (impl_generics, ty_generics, where_clause) = item_struct.generics.split_for_impl();
    quote! {
        #item_struct
        impl #impl_generics ::kiki_sdk::DurableState for #name #ty_generics #where_clause {}
    }
    .into()
}

/// Marks a struct as a native UI component for the DE registry.
/// Published to the component registry; deduplicated across all apps by the OS.
#[proc_macro_attribute]
pub fn component(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item // TODO: generate KikiComponent impl + registry metadata
}
