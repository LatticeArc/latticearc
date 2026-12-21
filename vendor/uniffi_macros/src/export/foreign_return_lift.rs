/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

//! Implementation-only opt-in for synchronous foreign trait return ownership.

use proc_macro2::{TokenStream, TokenTree};
use quote::quote;
use syn::{
    parse::Parser, punctuated::Punctuated, visit_mut::VisitMut, Attribute, Expr, Ident, Item,
    Lit, Meta, Path, Token,
};

use super::attributes::ExportTraitArgs;

const OPTION: &str = "foreign_return_lift";
const CONTEXT_ERROR: &str =
    "foreign_return_lift requires an unconditional synchronous foreign trait method in uniffi::export";

fn contains_option(tokens: TokenStream) -> bool {
    let mut start = true;
    for token in tokens {
        if start && matches!(&token, TokenTree::Ident(ident) if ident == OPTION) {
            return true;
        }
        start = matches!(token, TokenTree::Punct(punct) if punct.as_char() == ',');
    }
    false
}

fn conditional_option(meta: &Meta) -> bool {
    let Meta::List(list) = meta else { return false };
    if list.path.is_ident("cfg_attr") {
        if let Ok(nested) = Punctuated::<Meta, Token![,]>::parse_terminated.parse2(list.tokens.clone()) {
            return nested.iter().skip(1).any(conditional_option);
        }
        return contains_option(list.tokens.clone());
    }
    list.path.segments.first().is_some_and(|s| s.ident == "uniffi")
        && contains_option(list.tokens.clone())
}

fn uniffi_attribute(attr: &Attribute) -> bool {
    attr.path().segments.first().is_some_and(|s| s.ident == "uniffi")
}

fn has_option(attr: &Attribute) -> bool {
    match &attr.meta {
        Meta::List(list) => contains_option(list.tokens.clone()),
        _ => false,
    }
}

// Check every visible cfg_attr, including inactive and recursively nested lists.
// rustc-expanded active attributes instead undergo the ordinary checks below.
#[derive(Default)]
struct Scan {
    found: bool,
    error: Option<syn::Error>,
}

impl VisitMut for Scan {
    fn visit_attribute_mut(&mut self, attr: &mut Attribute) {
        if attr.path().is_ident("cfg_attr") && conditional_option(&attr.meta) {
            self.error = Some(syn::Error::new_spanned(attr, CONTEXT_ERROR));
        } else if uniffi_attribute(attr) && has_option(attr) {
            self.found = true;
        }
    }
}

/// Consume hooks before re-emitting the input; retain parsed paths separately
/// from all public signature and metadata fields. No-hook input is untouched.
pub(crate) fn consume(
    item: &mut Item,
    export_args: TokenStream,
    udl_mode: bool,
) -> syn::Result<Vec<(Ident, Path)>> {
    let mut scan = Scan::default();
    scan.visit_item_mut(item);
    if let Some(error) = scan.error {
        return Err(error);
    }
    if !scan.found {
        return Ok(Vec::new());
    }
    if udl_mode {
        return Err(syn::Error::new_spanned(item, CONTEXT_ERROR));
    }
    let Item::Trait(trait_item) = item else {
        return Err(syn::Error::new_spanned(item, CONTEXT_ERROR));
    };
    let args: ExportTraitArgs = syn::parse2(export_args)?;
    if !(args.foreign.is_some() || args.with_foreign.is_some() || args.callback_interface.is_some())
        || trait_item.attrs.iter().any(|a| {
            a.path().segments.last().is_some_and(|s| {
                s.ident == "remote" || s.ident == "udl_remote"
            })
        })
    {
        return Err(syn::Error::new_spanned(trait_item, CONTEXT_ERROR));
    }

    let mut hooks = Vec::new();
    for member in &mut trait_item.items {
        let syn::TraitItem::Fn(method) = member else { continue };
        let hook_count = method.attrs.iter().filter(|a| uniffi_attribute(a) && has_option(a)).count();
        if hook_count == 0 {
            continue;
        }
        // Stock method-attribute parsing replaces previous arguments. Do not
        // allow any second method/constructor attribute to reset an opt-in.
        let method_attributes = method.attrs.iter().filter(|a| {
            a.path().is_ident("uniffi") || a.path().segments.last().is_some_and(|s| {
                uniffi_attribute(a) && (s.ident == "method" || s.ident == "constructor")
            })
        }).count();
        if hook_count != 1 || method_attributes != 1 || method.sig.asyncness.is_some() {
            return Err(syn::Error::new_spanned(method, CONTEXT_ERROR));
        }
        for attr in &mut method.attrs {
            if !uniffi_attribute(attr) || !has_option(attr) {
                continue;
            }
            let method_path: Path = syn::parse_quote!(uniffi::method);
            if attr.path().segments.len() != 2
                || !attr.path().segments.last().is_some_and(|s| s.ident == "method")
            {
                return Err(syn::Error::new_spanned(attr, CONTEXT_ERROR));
            }
            let options = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?;
            let mut remaining = Vec::new();
            let mut hook = None;
            for option in options {
                if option.path().is_ident(OPTION) {
                    if hook.is_some() {
                        return Err(syn::Error::new_spanned(option, "duplicate foreign_return_lift"));
                    }
                    let Meta::NameValue(value) = option else {
                        return Err(syn::Error::new_spanned(option, "foreign_return_lift must be a string path"));
                    };
                    let Expr::Lit(value) = value.value else {
                        return Err(syn::Error::new_spanned(value, "foreign_return_lift must be a string path"));
                    };
                    let Lit::Str(value) = value.lit else {
                        return Err(syn::Error::new_spanned(value, "foreign_return_lift must be a string path"));
                    };
                    hook = Some(value.parse::<Path>()?);
                } else {
                    remaining.push(option);
                }
            }
            let Some(path) = hook else {
                return Err(syn::Error::new_spanned(attr, CONTEXT_ERROR));
            };
            hooks.push((method.sig.ident.clone(), path));
            attr.meta = if remaining.is_empty() {
                Meta::Path(method_path)
            } else {
                syn::parse2(quote!(uniffi::method(#(#remaining),*)))?
            };
        }
    }
    // Any option outside an ordinary method is unsupported, never ignored.
    let mut remaining = Scan::default();
    remaining.visit_item_mut(item);
    if remaining.found {
        return Err(syn::Error::new_spanned(item, CONTEXT_ERROR));
    }
    Ok(hooks)
}

/// Standalone method/constructor expansion cannot silently accept an opt-in.
/// Other stock options remain no-ops, preserving the existing editor behavior.
pub(crate) fn reject_unconsumed(args: TokenStream) -> syn::Result<()> {
    if contains_option(args.clone()) {
        return Err(syn::Error::new_spanned(args, CONTEXT_ERROR));
    }
    Ok(())
}

pub(crate) fn reject_remote_input(input: TokenStream) -> syn::Result<()> {
    let mut item: Item = syn::parse2(input)?;
    let mut scan = Scan::default();
    scan.visit_item_mut(&mut item);
    if let Some(error) = scan.error {
        return Err(error);
    }
    if scan.found {
        return Err(syn::Error::new_spanned(item, CONTEXT_ERROR));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use quote::ToTokens;

    fn prepare(source: &str, args: TokenStream, udl: bool) -> syn::Result<(Item, Vec<(Ident, Path)>)> {
        let mut item = syn::parse_str(source)?;
        let hooks = consume(&mut item, args, udl)?;
        Ok((item, hooks))
    }

    #[test]
    fn consumes_only_the_hook_and_preserves_the_signature_and_other_options() {
        let source = r#"trait Callback {
            #[uniffi::method(name = "foreign_name", foreign_return_lift = "crate::lift")]
            fn derive(&self, input: Vec<u8>) -> Vec<u8>;
        }"#;
        let (item, hooks) = prepare(source, quote!(foreign), false).unwrap();
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks[0].0, "derive");
        assert_eq!(hooks[0].1.to_token_stream().to_string(), "crate :: lift");
        assert_eq!(item.to_token_stream().to_string(), quote!(trait Callback {
            #[uniffi::method(name = "foreign_name")]
            fn derive(&self, input: Vec<u8>) -> Vec<u8>;
        }).to_string());
    }

    #[test]
    fn no_hook_input_is_token_identical() {
        let mut item: Item = syn::parse_quote!(trait Callback {
            #[cfg_attr(feature = "a", uniffi::method(name = "other"))]
            #[uniffi::method(default(value = Example::foreign_return_lift))]
            fn derive(&self, value: Example) -> Vec<u8>;
        });
        let before = item.to_token_stream().to_string();
        assert!(consume(&mut item, quote!(with_foreign), false).unwrap().is_empty());
        assert_eq!(before, item.to_token_stream().to_string());
    }

    #[test]
    fn allows_each_existing_foreign_trait_mode() {
        for args in [quote!(foreign), quote!(rust, foreign), quote!(with_foreign), quote!(callback_interface)] {
            let (_, hooks) = prepare(r#"trait Callback {
                #[uniffi::method(foreign_return_lift = "crate::lift")]
                fn derive(&self) -> Vec<u8>;
            }"#, args, false).unwrap();
            assert_eq!(hooks.len(), 1);
        }
    }

    #[test]
    fn rejects_unsupported_contexts_and_attributes() {
        let cases = [
            r#"#[uniffi::method(foreign_return_lift = "crate::lift")] fn free() {}"#,
            r#"impl Object { #[uniffi::method(foreign_return_lift = "crate::lift")] fn method(&self) {} }"#,
            r#"trait C { #[uniffi::constructor(foreign_return_lift = "crate::lift")] fn create() -> Self; }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift = "crate::lift")] async fn method(&self); }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift = "crate::a", foreign_return_lift = "crate::b")] fn method(&self); }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift = "crate::a")] #[uniffi::method(foreign_return_lift = "crate::b")] fn method(&self); }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift = "crate::lift")] #[uniffi::method] fn method(&self); }"#,
            r#"trait C { #[uniffi::method] #[uniffi::method(foreign_return_lift = "crate::lift")] fn method(&self); }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift = "crate::lift")] #[uniffi::method(name = "other")] fn method(&self); }"#,
            r#"trait C { #[uniffi::method(name = "other")] #[uniffi::method(foreign_return_lift = "crate::lift")] fn method(&self); }"#,
            r#"trait C { #[cfg_attr(any(), uniffi::method(foreign_return_lift = "crate::lift"))] fn method(&self); }"#,
            r#"trait C { #[cfg_attr(all(), uniffi::method(foreign_return_lift = "crate::lift"))] fn method(&self); }"#,
            r#"trait C { #[cfg_attr(any(), cfg_attr(all(), uniffi::method(foreign_return_lift = "crate::lift")))] fn method(&self); }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift)] fn method(&self); }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift = 7)] fn method(&self); }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift = crate::lift)] fn method(&self); }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift = "crate::lift()") ] fn method(&self); }"#,
            r#"trait C { #[uniffi::method(foreign_return_lift = "crate::lift; other") ] fn method(&self); }"#,
        ];
        for source in cases {
            assert!(prepare(source, quote!(foreign), false).is_err(), "{source}");
        }
    }

    #[test]
    fn rejects_rust_only_udl_remote_and_standalone_use() {
        let source = r#"trait C { #[uniffi::method(foreign_return_lift = "crate::lift")] fn method(&self); }"#;
        for args in [quote!(), quote!(rust)] {
            assert!(prepare(source, args, false).is_err());
        }
        assert!(prepare(source, quote!(foreign), true).is_err());
        assert!(reject_remote_input(source.parse().unwrap()).is_err());
        assert!(reject_unconsumed(quote!(foreign_return_lift = "crate::lift")).is_err());
        assert!(reject_unconsumed(quote!(name = "stock")).is_ok());
    }
}
