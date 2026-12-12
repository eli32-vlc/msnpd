package server

import (
	"errors"
	"sort"
	"strings"
)

var contactProfileTags = []string{
	"emails",
	"phones",
	"locations",
	"webSites",
	"annotations",
	"firstName",
	"MiddleName",
	"lastName",
	"Suffix",
	"NameTitle",
	"comment",
	"isMobileIMEnabled",
	"isFavorite",
	"isSmtp",
	"hasSpace",
	"spotWatchState",
	"birthdate",
	"primaryEmailType",
	"PrimaryLocation",
	"PrimaryPhone",
	"IsPrivate",
	"Anniversary",
	"Gender",
	"TimeZone",
	"IsNotMobileVisible",
	"FileAs",
}

var contactProfileTagSet = func() map[string]bool {
	out := make(map[string]bool, len(contactProfileTags))
	for _, tag := range contactProfileTags {
		out[tag] = true
	}
	return out
}()

func contactProfileTagForProperty(property string) (string, bool) {
	switch strings.ToLower(property) {
	case "comment":
		return "comment", true
	case "annotation":
		return "annotations", true
	case "contactemail":
		return "emails", true
	case "contactphone":
		return "phones", true
	case "contactlocation":
		return "locations", true
	case "contactwebsite":
		return "webSites", true
	case "firstname":
		return "firstName", true
	case "middlename":
		return "MiddleName", true
	case "lastname":
		return "lastName", true
	case "suffix":
		return "Suffix", true
	case "nametitle":
		return "NameTitle", true
	case "ismobileimenabled":
		return "isMobileIMEnabled", true
	case "isfavorite":
		return "isFavorite", true
	case "issmtp":
		return "isSmtp", true
	case "hasspace":
		return "hasSpace", true
	case "spotwatchstate":
		return "spotWatchState", true
	case "birthdate":
		return "birthdate", true
	case "primaryemailtype":
		return "primaryEmailType", true
	case "primarylocation":
		return "PrimaryLocation", true
	case "primaryphone":
		return "PrimaryPhone", true
	case "isprivate":
		return "IsPrivate", true
	case "anniversary":
		return "Anniversary", true
	case "gender":
		return "Gender", true
	case "timezone":
		return "TimeZone", true
	case "isnotmobilevisible":
		return "IsNotMobileVisible", true
	case "fileas":
		return "FileAs", true
	}
	return "", false
}

func serializeContactProfileXML(node *xmlNode) (string, error) {
	if node == nil {
		return "", errors.New("missing contact profile XML")
	}
	nodes := 0
	var out strings.Builder
	if err := serializeContactProfileNode(&out, node, 0, &nodes); err != nil {
		return "", err
	}
	if out.Len() == 0 || out.Len() > 64*1024 {
		return "", errors.New("invalid contact profile size")
	}
	return out.String(), nil
}

func serializeContactProfileNode(out *strings.Builder, node *xmlNode, depth int, nodes *int) error {
	if depth > 16 {
		return errors.New("contact profile XML nesting too deep")
	}
	*nodes++
	if *nodes > 512 {
		return errors.New("contact profile XML too large")
	}
	if node.name == "" || len(node.name) > 128 || strings.ContainsAny(node.name, "<>&\"' \t\r\n") {
		return errors.New("invalid contact profile XML")
	}
	out.WriteString("<")
	out.WriteString(node.name)
	attrs := make([]string, 0, len(node.attrs))
	for name := range node.attrs {
		attrs = append(attrs, name)
	}
	sort.Strings(attrs)
	for _, name := range attrs {
		if name == "" || len(name) > 64 || strings.ContainsAny(name, "<>&\"' \t\r\n") {
			return errors.New("invalid contact profile XML attribute")
		}
		out.WriteString(" ")
		out.WriteString(name)
		out.WriteString(`="`)
		out.WriteString(xmlEscape(node.attrs[name]))
		out.WriteString(`"`)
	}
	out.WriteString(">")
	out.WriteString(xmlEscape(node.text.String()))
	for _, child := range node.children {
		if err := serializeContactProfileNode(out, child, depth+1, nodes); err != nil {
			return err
		}
	}
	out.WriteString("</")
	out.WriteString(node.name)
	out.WriteString(">")
	return nil
}

func soapContactProfileUpdates(contactInfo *xmlNode, properties []string, initial, isMe bool) ([]ContactProfileFragmentUpdate, error) {
	if contactInfo == nil {
		return nil, nil
	}
	selected := make(map[string]bool)
	if initial || len(properties) == 0 {
		for _, tag := range contactProfileTags {
			selected[tag] = true
		}
	} else {
		for _, property := range properties {
			if tag, ok := contactProfileTagForProperty(property); ok {
				selected[tag] = true
			}
		}
	}
	if isMe {
		delete(selected, "annotations")
	}
	updates := make([]ContactProfileFragmentUpdate, 0, len(selected))
	for _, tag := range contactProfileTags {
		if !selected[tag] {
			continue
		}
		node := xmlChild(contactInfo, tag)
		if node == nil {
			if !initial {
				updates = append(updates, ContactProfileFragmentUpdate{Tag: tag, Delete: true})
			}
			continue
		}
		fragment, err := serializeContactProfileXML(node)
		if err != nil {
			return nil, err
		}
		updates = append(updates, ContactProfileFragmentUpdate{Tag: tag, Fragment: fragment})
	}
	return updates, nil
}

func mergeContactProfileAnnotations(existingFragment string, node *xmlNode) (string, error) {
	type annotation struct {
		name  string
		value string
	}
	order := make([]string, 0, 8)
	values := make(map[string]string)
	if existingFragment != "" {
		existing, err := parseXMLTree([]byte(existingFragment))
		if err == nil {
			for _, item := range xmlChildren(existing, "Annotation") {
				name := xmlText(xmlChild(item, "Name"))
				if name == "" {
					continue
				}
				if _, ok := values[name]; !ok {
					order = append(order, name)
				}
				values[name] = xmlText(xmlChild(item, "Value"))
			}
		}
	}
	for _, item := range xmlChildren(node, "Annotation") {
		name := xmlText(xmlChild(item, "Name"))
		if name == "" {
			continue
		}
		if _, ok := values[name]; !ok {
			order = append(order, name)
		}
		values[name] = xmlText(xmlChild(item, "Value"))
	}
	if len(order) == 0 {
		return `<annotations/>`, nil
	}
	var out strings.Builder
	out.WriteString(`<annotations>`)
	for _, name := range order {
		out.WriteString(`<Annotation><Name>`)
		out.WriteString(xmlEscape(name))
		out.WriteString(`</Name><Value>`)
		out.WriteString(xmlEscape(values[name]))
		out.WriteString(`</Value></Annotation>`)
	}
	out.WriteString(`</annotations>`)
	return out.String(), nil
}

func mergeContactProfileUpdates(ownerEmail, targetEmail string, store *Store, updates []ContactProfileFragmentUpdate) ([]ContactProfileFragmentUpdate, error) {
	for i, update := range updates {
		if update.Tag != "annotations" || update.Delete {
			continue
		}
		node, err := parseXMLTree([]byte(update.Fragment))
		if err != nil {
			return nil, err
		}
		existing := ""
		fragments, err := store.ContactProfileFragments(ownerEmail, targetEmail)
		if err == nil {
			existing = fragments["annotations"].Fragment
		}
		merged, err := mergeContactProfileAnnotations(existing, node)
		if err != nil {
			return nil, err
		}
		updates[i].Fragment = merged
	}
	return updates, nil
}
