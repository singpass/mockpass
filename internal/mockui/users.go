package mockui

import (
	"strings"

	"github.com/singpass/mockpass/internal/config"
)

var accountTypeLabels = map[config.AccountType]string{
	config.AccountTypeStandard: "Standard",
	config.AccountTypeForeign:  "Foreign (SFA)",
}

var usersEditor = editor[config.User]{
	section:  "users",
	listPath: "/_mock/users",
	listPage: "users",
	formPage: "user",
	list:     usersList,
	items:    func(cfg *config.Config) *[]config.User { return &cfg.Users },
	blank:    func(*config.Config) config.User { return config.User{} },
	fromForm: userFromForm,
	render:   userFormPage,
	labels: map[string]string{
		"uinfin":       "NRIC/FIN",
		"uuid":         "UUID",
		"accountType":  "Account type",
		"foreignId":    "Foreign ID",
		"foreignIdCoi": "Foreign ID country of issue",
	},
}

type usersPage struct {
	listHeader
	Users []userSummary
}

type userSummary struct {
	Index       int
	UINFIN      string
	Name        string
	AccountType string
}

type userForm struct {
	itemForm
	UINFIN       string
	UUID         string
	Name         string
	Email        string
	Mobileno     string
	ForeignID    string
	ForeignIDCOI string
	AccountTypes []option
}

func usersList(cfg *config.Config, header listHeader) any {
	summaries := make([]userSummary, len(cfg.Users))
	for i, user := range cfg.Users {
		summaries[i] = userSummary{Index: i, UINFIN: user.UINFIN, Name: user.Name, AccountType: accountTypeLabels[accountType(user)]}
	}
	return usersPage{listHeader: header, Users: summaries}
}

func userFromForm(form formValues, original config.User) (config.User, []string) {
	user := config.User{
		UINFIN:       strings.TrimSpace(form.get("uinfin")),
		UUID:         strings.TrimSpace(form.get("uuid")),
		Name:         strings.TrimSpace(form.get("name")),
		Email:        strings.TrimSpace(form.get("email")),
		Mobileno:     strings.TrimSpace(form.get("mobileno")),
		AccountType:  config.AccountType(form.get("accountType")),
		ForeignID:    strings.TrimSpace(form.get("foreignId")),
		ForeignIDCOI: strings.TrimSpace(form.get("foreignIdCoi")),
		Myinfo:       original.Myinfo,
	}
	if original.AccountType == "" && user.AccountType == config.AccountTypeStandard {
		user.AccountType = ""
	}
	return user, nil
}

func userFormPage(form itemForm, user config.User) any {
	return userForm{
		itemForm:     form,
		UINFIN:       user.UINFIN,
		UUID:         user.UUID,
		Name:         user.Name,
		Email:        user.Email,
		Mobileno:     user.Mobileno,
		ForeignID:    user.ForeignID,
		ForeignIDCOI: user.ForeignIDCOI,
		AccountTypes: options(config.AccountTypes, func(accountType config.AccountType) string { return accountTypeLabels[accountType] },
			func(selected config.AccountType) bool { return selected == accountType(user) }),
	}
}

func accountType(user config.User) config.AccountType {
	if user.AccountType == "" {
		return config.AccountTypeStandard
	}
	return user.AccountType
}
